"""Guided Google Flow login using an isolated Chrome session over CDP & WebSocket."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
from urllib.parse import urlparse
import urllib.request
import uuid

import websockets

from ..core.logger import debug_logger

FLOW_PROJECTS_URL = "https://flow.google.com/projects"
FLOW_SESSION_COOKIE_NAMES = frozenset({"OSID", "__Secure-OSID"})
GOOGLE_ACCOUNT_COOKIE_NAMES = frozenset(
    {
        "SID",
        "HSID",
        "SSID",
        "APISID",
        "SAPISID",
        "__Secure-1PSID",
        "__Secure-3PSID",
    }
)
RELEVANT_DOMAIN_SUFFIXES = ("google.com", "flow.google.com", "labs.google")


def is_running_in_docker() -> bool:
    """Detect whether the server is executing inside a container."""
    if Path("/.dockerenv").exists():
        return True
    try:
        cgroup = Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="ignore")
        return any(token in cgroup for token in ("docker", "containerd", "kubepods"))
    except OSError:
        return False


def _detect_playwright_chromium() -> Optional[str]:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            exe = Path(p.chromium.executable_path)
            if exe.is_file():
                return str(exe)
    except Exception:
        pass
    return None


def detect_chrome_binary(explicit_path: Optional[str] = None) -> Optional[str]:
    """Locate a local Chrome or Chromium executable."""
    candidates: List[str] = []
    for raw in (explicit_path, os.environ.get("FLOW2API_GUIDED_LOGIN_CHROME")):
        if raw and str(raw).strip():
            candidates.append(str(raw).strip())

    if sys.platform == "darwin":
        candidates.extend(
            [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            ]
        )
    elif sys.platform.startswith("linux"):
        candidates.extend(
            [
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
                "/usr/bin/google-chrome",
                "/usr/bin/chromium",
                "/usr/bin/chromium-browser",
            ]
        )
    elif os.name == "nt":
        for env_key in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env_key)
            if base:
                candidates.append(
                    str(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe")
                )

    for candidate in candidates:
        resolved = shutil.which(candidate) if os.sep not in candidate else candidate
        if resolved and Path(resolved).is_file():
            return resolved
    return _detect_playwright_chromium()


def allocate_ephemeral_port() -> int:
    """Reserve a free localhost TCP port for Chrome CDP."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def is_flow_page_url(url: str) -> bool:
    """Return True when the active Chrome tab has landed on flow.google.com."""
    try:
        parsed = urlparse(str(url or "").strip())
    except Exception:
        return False
    return parsed.scheme == "https" and (parsed.hostname or "").lower() == "flow.google.com"


def _is_relevant_cookie_domain(domain: str) -> bool:
    normalized = str(domain or "").strip().lstrip(".").lower()
    if not normalized:
        return False
    return any(
        normalized == suffix or normalized.endswith(f".{suffix}")
        for suffix in RELEVANT_DOMAIN_SUFFIXES
    )


def filter_and_normalize_cdp_cookies(
    raw_cookies: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], bool]:
    """Filter CDP cookies to Google/Flow domains and verify required login groups."""
    normalized: List[Dict[str, Any]] = []
    seen_keys: set[Tuple[str, str, str]] = set()
    names_for_flow: set[str] = set()

    for item in raw_cookies or []:
        if not isinstance(item, dict):
            continue
        if item.get("partitionKey") is not None or item.get("partitioned"):
            continue
        name = str(item.get("name") or "").strip()
        value = str(item.get("value") or "")
        domain = str(item.get("domain") or "").strip()
        if not name or not _is_relevant_cookie_domain(domain):
            continue
        path = str(item.get("path") or "/").strip() or "/"
        dedupe_key = (domain.lower(), path, name)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)

        entry: Dict[str, Any] = {
            "name": name,
            "value": value,
            "domain": domain,
            "path": path,
            "secure": bool(item.get("secure", False)),
            "httpOnly": bool(item.get("httpOnly", False)),
            "hostOnly": not domain.startswith("."),
        }
        same_site = str(item.get("sameSite") or "").strip()
        if same_site in {"Strict", "Lax", "None"}:
            entry["sameSite"] = same_site
        expires = item.get("expires")
        if isinstance(expires, (int, float)) and expires > 0:
            entry["expires"] = float(expires)

        normalized.append(entry)
        domain_host = domain.lstrip(".").lower()
        if (
            domain_host == "flow.google.com"
            or domain_host == "google.com"
            or (
                domain.startswith(".")
                and "flow.google.com".endswith(domain_host)
            )
        ):
            names_for_flow.add(name)

    has_flow_session = bool(names_for_flow.intersection(FLOW_SESSION_COOKIE_NAMES))
    has_google_account = bool(names_for_flow.intersection(GOOGLE_ACCOUNT_COOKIE_NAMES))
    return normalized, (has_flow_session and has_google_account)


class SimpleCDPClient:
    """Minimal RFC 6455 localhost WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 10.0):
        parsed = urlparse(ws_url)
        if parsed.scheme != "ws" or not parsed.hostname:
            raise ValueError(f"Unsupported CDP WebSocket URL: {ws_url}")
        self.host = parsed.hostname
        self.port = parsed.port or 80
        self.path = parsed.path or "/"
        if parsed.query:
            self.path = f"{self.path}?{parsed.query}"
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._buf = bytearray()
        self._next_id = 1

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        ).encode("ascii")
        sock.sendall(request)
        self._sock = sock
        self._buf.clear()
        header_bytes = self._recv_until(b"\r\n\r\n")
        status_line = header_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 101 " not in status_line:
            self.close()
            raise ConnectionError(f"CDP WebSocket handshake failed: {status_line}")

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _recv_until(self, marker: bytes) -> bytes:
        assert self._sock is not None
        while True:
            idx = self._buf.find(marker)
            if idx != -1:
                end = idx + len(marker)
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("CDP socket closed during handshake")
            self._buf.extend(chunk)

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("CDP socket closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        assert self._sock is not None
        first_byte = 0x80 | (opcode & 0x0F)
        length = len(payload)
        mask_key = os.urandom(4)
        header = bytearray([first_byte])
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _read_message(self) -> str:
        fragments: List[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:  # CLOSE
                raise EOFError("CDP WebSocket closed by Chrome")
            if opcode == 0x9:  # PING
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # PONG
                continue
            if opcode in (0x1, 0x2, 0x0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")

    def call(
        self, method: str, params: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        message = json.dumps(
            {"id": req_id, "method": method, "params": params or {}},
            separators=(",", ":"),
        ).encode("utf-8")
        self._send_frame(0x1, message)
        while True:
            raw = self._read_message()
            data = json.loads(raw)
            if data.get("id") != req_id:
                continue
            if "error" in data and data["error"]:
                raise RuntimeError(f"CDP {method} failed: {data['error']}")
            return data.get("result") or {}


class CDPPageBridge:
    """Async CDP bridge streaming JPEG screencast frames and forwarding input."""

    VIEWPORT_WIDTH = 1280
    VIEWPORT_HEIGHT = 800

    def __init__(self, page_ws_url: str, on_frame, on_url_change=None) -> None:
        self.page_ws_url = page_ws_url
        self._on_frame = on_frame
        self._on_url_change = on_url_change
        self._ws = None
        self._reader_task: Optional[asyncio.Task] = None
        self._pending: Dict[int, asyncio.Future] = {}
        self._next_id = 1
        self._closed = False
        self.latest_frame: Optional[Dict[str, Any]] = None

    async def start(self) -> None:
        self._ws = await websockets.connect(
            self.page_ws_url,
            max_size=16 * 1024 * 1024,
            ping_interval=None,
        )
        self._reader_task = asyncio.create_task(self._read_loop())
        await self.call("Page.enable")
        await self.call(
            "Emulation.setDeviceMetricsOverride",
            {
                "width": self.VIEWPORT_WIDTH,
                "height": self.VIEWPORT_HEIGHT,
                "deviceScaleFactor": 1,
                "mobile": False,
            },
        )
        await self.call(
            "Page.startScreencast",
            {
                "format": "jpeg",
                "quality": 75,
                "maxWidth": self.VIEWPORT_WIDTH,
                "maxHeight": self.VIEWPORT_HEIGHT,
                "everyNthFrame": 1,
            },
        )

    async def close(self) -> None:
        self._closed = True
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
        if self._ws is not None:
            try:
                await self._ws.close()
            except Exception:
                pass
            self._ws = None
        for fut in self._pending.values():
            if not fut.done():
                fut.cancel()
        self._pending.clear()

    async def call(
        self, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 10.0
    ) -> Dict[str, Any]:
        if self._ws is None or self._closed:
            raise RuntimeError("CDPPageBridge is closed")
        req_id = self._next_id
        self._next_id += 1
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._pending[req_id] = fut
        await self._ws.send(
            json.dumps(
                {"id": req_id, "method": method, "params": params or {}},
                separators=(",", ":"),
            )
        )
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(req_id, None)

    async def _send_no_wait(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        if self._ws is None or self._closed:
            return
        req_id = self._next_id
        self._next_id += 1
        try:
            await self._ws.send(
                json.dumps(
                    {"id": req_id, "method": method, "params": params or {}},
                    separators=(",", ":"),
                )
            )
        except Exception:
            pass

    async def _read_loop(self) -> None:
        assert self._ws is not None
        try:
            async for raw in self._ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self._pending.get(msg["id"])
                    if fut and not fut.done():
                        if msg.get("error"):
                            fut.set_exception(RuntimeError(str(msg["error"])))
                        else:
                            fut.set_result(msg.get("result") or {})
                    continue

                method = msg.get("method")
                params = msg.get("params") or {}
                if method == "Page.screencastFrame":
                    sid = params.get("sessionId")
                    if sid is not None:
                        await self._send_no_wait(
                            "Page.screencastFrameAck", {"sessionId": sid}
                        )
                    meta = params.get("metadata") or {}
                    frame_payload = {
                        "type": "frame",
                        "data": params.get("data", ""),
                        "width": int(meta.get("deviceWidth") or self.VIEWPORT_WIDTH),
                        "height": int(meta.get("deviceHeight") or self.VIEWPORT_HEIGHT),
                    }
                    self.latest_frame = frame_payload
                    await self._on_frame(frame_payload)
                elif method == "Page.frameNavigated":
                    frame = params.get("frame") or {}
                    if not frame.get("parentId") and frame.get("url") and self._on_url_change:
                        await self._on_url_change(str(frame["url"]))
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    async def handle_client_action(self, msg: Dict[str, Any]) -> None:
        action = str(msg.get("type") or "")
        if action == "mouse":
            event_type = str(msg.get("event") or "mouseMoved")
            if event_type not in {"mousePressed", "mouseReleased", "mouseMoved", "mouseWheel"}:
                return
            x = max(0, min(self.VIEWPORT_WIDTH, int(msg.get("x") or 0)))
            y = max(0, min(self.VIEWPORT_HEIGHT, int(msg.get("y") or 0)))
            button = str(msg.get("button") or "left")
            if button not in {"left", "right", "middle", "none"}:
                button = "left"
            params: Dict[str, Any] = {
                "type": event_type,
                "x": x,
                "y": y,
                "modifiers": int(msg.get("modifiers") or 0),
            }
            if event_type == "mouseWheel":
                params["deltaX"] = float(msg.get("deltaX") or 0)
                params["deltaY"] = float(msg.get("deltaY") or 0)
            else:
                params["button"] = "none" if event_type == "mouseMoved" else button
                params["clickCount"] = int(msg.get("clickCount") or (1 if event_type != "mouseMoved" else 0))
            await self.call("Input.dispatchMouseEvent", params)
        elif action in {"keydown", "keyup"}:
            key = str(msg.get("key") or "")
            if not key:
                return
            code = str(msg.get("code") or "")
            key_code = int(msg.get("keyCode") or 0)
            modifiers = int(msg.get("modifiers") or 0)
            cdp_type = "rawKeyDown" if action == "keydown" else "keyUp"
            params = {
                "type": cdp_type,
                "key": key,
                "code": code,
                "windowsVirtualKeyCode": key_code,
                "nativeVirtualKeyCode": key_code,
                "modifiers": modifiers,
            }
            if action == "keydown" and len(key) == 1 and not (modifiers & 6):
                params["type"] = "keyDown"
                params["text"] = key
                params["unmodifiedText"] = key
            await self.call("Input.dispatchKeyEvent", params)
        elif action in {"text", "paste"}:
            text = str(msg.get("text") or "")
            if text:
                await self.call("Input.insertText", {"text": text})
        elif action == "reload":
            await self.call("Page.reload")
        elif action == "back":
            hist = await self.call("Page.getNavigationHistory")
            idx = int(hist.get("currentIndex") or 0)
            entries = hist.get("entries") or []
            if idx > 0 and idx - 1 < len(entries):
                entry_id = entries[idx - 1].get("id")
                if entry_id is not None:
                    await self.call("Page.navigateToHistoryEntry", {"entryId": entry_id})
        elif action == "navigate":
            target_url = str(msg.get("url") or "").strip()
            if target_url.startswith("https://"):
                await self.call("Page.navigate", {"url": target_url})


def _http_get_json(url: str, timeout: float = 2.0) -> Any:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _terminate_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:
            pass


class GuidedLoginManager:
    """Manages isolated Chrome sessions for Google Flow guided sign-in."""

    def __init__(self) -> None:
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._secrets: Dict[str, str] = {}
        self._tasks: Dict[str, asyncio.Task] = {}
        self._bridges: Dict[str, CDPPageBridge] = {}
        self._viewers: Dict[str, Set[Any]] = {}

    @staticmethod
    def get_capabilities() -> Dict[str, Any]:
        in_docker = is_running_in_docker()
        chrome_path = detect_chrome_binary()
        return {
            "available": bool(chrome_path),
            "in_docker": in_docker,
            "chrome_found": bool(chrome_path),
            "chrome_path": chrome_path,
            "supports_web_link": bool(chrome_path),
        }

    def verify_session_token(self, session_id: str, token: str) -> bool:
        expected = self._secrets.get(session_id)
        if not expected or not token:
            return False
        return secrets.compare_digest(expected, str(token))

    def get_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        session = self._sessions.get(session_id)
        if not session:
            return None
        return dict(session)

    async def _broadcast_to_viewers(self, session_id: str, payload: Dict[str, Any]) -> None:
        viewers = list(self._viewers.get(session_id) or [])
        if not viewers:
            return
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        dead = []
        for ws in viewers:
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        if dead:
            bucket = self._viewers.get(session_id)
            if bucket is not None:
                for ws in dead:
                    bucket.discard(ws)

    async def attach_viewer(self, session_id: str, websocket: Any) -> None:
        bucket = self._viewers.setdefault(session_id, set())
        bucket.add(websocket)
        session = self.get_status(session_id)
        if session:
            await websocket.send_text(
                json.dumps(
                    {"type": "status", **session},
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            )
        bridge = self._bridges.get(session_id)
        if bridge and bridge.latest_frame:
            await websocket.send_text(
                json.dumps(bridge.latest_frame, separators=(",", ":"))
            )

    def detach_viewer(self, session_id: str, websocket: Any) -> None:
        bucket = self._viewers.get(session_id)
        if bucket is not None:
            bucket.discard(websocket)

    async def handle_viewer_message(self, session_id: str, msg: Dict[str, Any]) -> None:
        if not isinstance(msg, dict):
            return
        if msg.get("type") == "cancel":
            await self.cancel_session(session_id)
            return
        bridge = self._bridges.get(session_id)
        if bridge is not None:
            await bridge.handle_client_action(msg)

    async def start_session(
        self,
        token_manager: Any,
        concurrency_manager: Any = None,
        login_account: Optional[str] = None,
        remark: Optional[str] = None,
        timeout: int = 300,
        headless: bool = True,
    ) -> Dict[str, Any]:
        caps = self.get_capabilities()
        if not caps["available"]:
            raise ValueError(
                "当前环境未检测到可用 Chrome/Chromium，请使用本地引导登录脚本"
            )

        for active_id, active_session in list(self._sessions.items()):
            if active_session.get("status") in {"starting", "waiting_login"}:
                await self.cancel_session(active_id)

        session_id = uuid.uuid4().hex[:12]
        access_token = secrets.token_urlsafe(24)
        self._secrets[session_id] = access_token
        self._viewers[session_id] = set()
        self._sessions[session_id] = {
            "session_id": session_id,
            "status": "starting",
            "message": "正在启动临时 Chrome...",
            "email": None,
            "credits": None,
            "project_id": None,
            "updated": False,
            "error": None,
            "cancelled": False,
            "url": FLOW_PROJECTS_URL,
            "login_url": f"/guided-login/{session_id}?token={access_token}",
            "headless": bool(headless),
        }
        task = asyncio.create_task(
            self._run_session(
                session_id=session_id,
                chrome_path=str(caps["chrome_path"]),
                token_manager=token_manager,
                concurrency_manager=concurrency_manager,
                login_account=login_account,
                remark=remark,
                timeout=timeout,
                headless=bool(headless),
            )
        )
        self._tasks[session_id] = task
        return dict(self._sessions[session_id])

    async def cancel_session(self, session_id: str) -> bool:
        session = self._sessions.get(session_id)
        if not session:
            return False
        session["cancelled"] = True
        if session["status"] in {"starting", "waiting_login", "saving"}:
            session["status"] = "cancelled"
            session["message"] = "已取消引导登录"
            await self._broadcast_to_viewers(session_id, {"type": "status", **session})
        task = self._tasks.get(session_id)
        if task and not task.done():
            task.cancel()
        return True

    async def _run_session(
        self,
        *,
        session_id: str,
        chrome_path: str,
        token_manager: Any,
        concurrency_manager: Any,
        login_account: Optional[str],
        remark: Optional[str],
        timeout: int,
        headless: bool,
    ) -> None:
        session = self._sessions[session_id]
        profile_dir = tempfile.mkdtemp(prefix="flow2api-guided-")
        port = allocate_ephemeral_port()
        proc: Optional[subprocess.Popen] = None
        client: Optional[SimpleCDPClient] = None
        bridge: Optional[CDPPageBridge] = None

        async def _push_status() -> None:
            await self._broadcast_to_viewers(session_id, {"type": "status", **session})

        try:
            cmd = [
                chrome_path,
                f"--remote-debugging-port={port}",
                "--remote-allow-origins=*",
                f"--user-data-dir={profile_dir}",
                "--window-size=1280,820",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-blink-features=AutomationControlled",
            ]
            if headless:
                cmd.extend(["--headless=new", "--disable-gpu"])
                if is_running_in_docker():
                    cmd.append("--no-sandbox")
            cmd.append(FLOW_PROJECTS_URL)

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            deadline = time.monotonic() + max(30, int(timeout))
            ws_url: Optional[str] = None
            page_ws_url: Optional[str] = None

            while time.monotonic() < deadline and not session["cancelled"]:
                if proc.poll() is not None:
                    raise RuntimeError("浏览器窗口已关闭，登录未完成")
                try:
                    if not ws_url:
                        version = await asyncio.to_thread(
                            _http_get_json, f"http://127.0.0.1:{port}/json/version", 1.5
                        )
                        ws_url = version.get("webSocketDebuggerUrl")
                    if ws_url and not page_ws_url:
                        targets = await asyncio.to_thread(
                            _http_get_json, f"http://127.0.0.1:{port}/json/list", 1.5
                        )
                        for t in targets if isinstance(targets, list) else []:
                            if (
                                isinstance(t, dict)
                                and t.get("type") == "page"
                                and t.get("webSocketDebuggerUrl")
                            ):
                                page_ws_url = str(t["webSocketDebuggerUrl"])
                                break
                    if ws_url and page_ws_url:
                        break
                except Exception:
                    await asyncio.sleep(0.35)

            if session["cancelled"]:
                return
            if not ws_url or not page_ws_url:
                raise TimeoutError(f"等待登录超时（超过 {timeout} 秒）")

            client = SimpleCDPClient(ws_url, timeout=10.0)
            await asyncio.to_thread(client.connect)

            async def _on_frame(frame_payload: Dict[str, Any]) -> None:
                await self._broadcast_to_viewers(session_id, frame_payload)

            async def _on_url_change(new_url: str) -> None:
                if new_url != session.get("url"):
                    session["url"] = new_url
                    await _push_status()

            bridge = CDPPageBridge(
                page_ws_url,
                on_frame=_on_frame,
                on_url_change=_on_url_change,
            )
            await bridge.start()
            self._bridges[session_id] = bridge

            session["status"] = "waiting_login"
            session["message"] = "等待用户在浏览器中完成 Google 登录..."
            await _push_status()

            captured_cookies: Optional[List[Dict[str, Any]]] = None
            while time.monotonic() < deadline and not session["cancelled"]:
                if proc.poll() is not None:
                    raise RuntimeError("浏览器窗口已关闭，登录未完成")
                try:
                    targets = await asyncio.to_thread(
                        _http_get_json, f"http://127.0.0.1:{port}/json/list", 1.5
                    )
                except Exception:
                    targets = []

                page_urls = [
                    str(t.get("url") or "")
                    for t in (targets if isinstance(targets, list) else [])
                    if isinstance(t, dict) and t.get("type") == "page"
                ]
                if page_urls and page_urls[0] != session.get("url"):
                    session["url"] = page_urls[0]
                    await _push_status()

                on_flow = any(is_flow_page_url(url) for url in page_urls)
                if on_flow:
                    res = await asyncio.to_thread(client.call, "Storage.getCookies")
                    cookies, ok = filter_and_normalize_cdp_cookies(
                        res.get("cookies") or []
                    )
                    if ok:
                        await asyncio.sleep(2.0)
                        res2 = await asyncio.to_thread(client.call, "Storage.getCookies")
                        cookies2, ok2 = filter_and_normalize_cdp_cookies(
                            res2.get("cookies") or []
                        )
                        captured_cookies = cookies2 if ok2 else cookies
                        break
                await asyncio.sleep(2.0)

            if session["cancelled"]:
                return
            if not captured_cookies:
                raise TimeoutError(f"等待登录超时（超过 {timeout} 秒）")

            session["status"] = "saving"
            session["message"] = "正在保存账号凭证到系统..."
            await _push_status()

            cookies_json = json.dumps(
                captured_cookies, ensure_ascii=False, separators=(",", ":")
            )
            saved_email, updated, credits, project_id = await self._persist_cookies(
                token_manager=token_manager,
                concurrency_manager=concurrency_manager,
                cookies_json=cookies_json,
                login_account=login_account,
                remark=remark,
            )
            session["status"] = "succeeded"
            session["email"] = saved_email
            session["credits"] = credits
            session["project_id"] = project_id
            session["updated"] = updated
            session["message"] = (
                f"Token updated for {saved_email}"
                if updated
                else f"Token added for {saved_email}"
            )
            await _push_status()
            await asyncio.sleep(1.5)
        except asyncio.CancelledError:
            session["status"] = "cancelled"
            session["message"] = "已取消引导登录"
            await _push_status()
        except Exception as exc:
            debug_logger.log_warning(f"[GUIDED_LOGIN] Session {session_id} failed: {exc}")
            if not session["cancelled"]:
                session["status"] = "failed"
                session["error"] = str(exc)
                session["message"] = f"引导登录失败: {exc}"
                await _push_status()
        finally:
            self._bridges.pop(session_id, None)
            if bridge is not None:
                await bridge.close()
            if client is not None:
                client.close()
            if proc is not None:
                await asyncio.to_thread(_terminate_process, proc)
            shutil.rmtree(profile_dir, ignore_errors=True)
            self._tasks.pop(session_id, None)

    async def _persist_cookies(
        self,
        *,
        token_manager: Any,
        concurrency_manager: Any,
        cookies_json: str,
        login_account: Optional[str],
        remark: Optional[str],
    ) -> Tuple[str, bool, Optional[int], Optional[str]]:
        normalized_hint = str(login_account or "").strip().lower() or None
        try:
            new_token = await token_manager.add_token(
                st="",
                remark=remark,
                protocol_mode="protocol",
                google_cookies=cookies_json,
                login_account=normalized_hint,
                auto_refresh_enabled=True,
                refresh_interval_minutes=30,
            )
            if concurrency_manager:
                await concurrency_manager.reset_token(
                    new_token.id,
                    image_concurrency=new_token.image_concurrency,
                    video_concurrency=new_token.video_concurrency,
                )
            return (
                new_token.email,
                False,
                getattr(new_token, "credits", None),
                getattr(new_token, "current_project_id", None),
            )
        except ValueError as exc:
            detail = str(exc)
            match = re.search(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", detail)
            existing_email = (match.group(1).lower() if match else normalized_hint)
            if not existing_email or (
                "已存在" not in detail and "already exists" not in detail.lower()
            ):
                raise
            existing = await token_manager.db.get_token_by_email(existing_email)
            if existing is None:
                raise
            session_value = (
                f"frontend-{hashlib.sha256(cookies_json.encode('utf-8')).hexdigest()[:32]}"
            )
            result = await token_manager.flow_client.st_to_at(
                session_value,
                google_cookies=cookies_json,
                token_id=existing.id,
            )
            at = result["access_token"]
            expires = result.get("expires")
            at_expires = None
            if expires:
                try:
                    at_expires = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                except Exception:
                    pass
            await token_manager.update_token(
                token_id=existing.id,
                st=session_value,
                at=at,
                at_expires=at_expires,
                email=existing_email,
                remark=remark,
                protocol_mode="protocol",
                google_cookies=cookies_json,
                login_account=existing_email,
            )
            await token_manager.mark_cookie_validated(existing.id, existing_email)
            updated_token = await token_manager.get_token(existing.id)
            if concurrency_manager and updated_token:
                await concurrency_manager.reset_token(
                    existing.id,
                    image_concurrency=updated_token.image_concurrency,
                    video_concurrency=updated_token.video_concurrency,
                )
            target_token = updated_token or existing
            return (
                existing_email,
                True,
                getattr(target_token, "credits", None),
                getattr(target_token, "current_project_id", None),
            )


guided_login_manager = GuidedLoginManager()
