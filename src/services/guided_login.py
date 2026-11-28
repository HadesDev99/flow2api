"""Guided Google Flow login using an isolated temporary Chrome session over CDP."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
from urllib.parse import urlparse
import urllib.request
import uuid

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


def detect_chrome_binary(explicit_path: Optional[str] = None) -> Optional[str]:
    """Locate a local desktop Chrome/Chromium executable."""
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
    return None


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
    """Manages server-side temporary Chrome sessions for Google Flow sign-in."""

    def __init__(self) -> None:
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._tasks: Dict[str, asyncio.Task] = {}

    @staticmethod
    def get_capabilities() -> Dict[str, Any]:
        in_docker = is_running_in_docker()
        chrome_path = detect_chrome_binary()
        return {
            "available": bool(chrome_path) and not in_docker,
            "in_docker": in_docker,
            "chrome_found": bool(chrome_path),
            "chrome_path": chrome_path,
        }

    def get_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        session = self._sessions.get(session_id)
        if not session:
            return None
        return dict(session)

    async def start_session(
        self,
        token_manager: Any,
        concurrency_manager: Any = None,
        login_account: Optional[str] = None,
        remark: Optional[str] = None,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        caps = self.get_capabilities()
        if not caps["available"]:
            raise ValueError(
                "当前环境不支持直接打开桌面 Chrome，请使用本地引导登录脚本"
            )

        for active_id, active_session in list(self._sessions.items()):
            if active_session.get("status") in {"starting", "waiting_login"}:
                await self.cancel_session(active_id)

        session_id = uuid.uuid4().hex[:12]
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
    ) -> None:
        session = self._sessions[session_id]
        profile_dir = tempfile.mkdtemp(prefix="flow2api-guided-")
        port = allocate_ephemeral_port()
        proc: Optional[subprocess.Popen] = None
        client: Optional[SimpleCDPClient] = None

        try:
            cmd = [
                chrome_path,
                f"--remote-debugging-port={port}",
                "--remote-allow-origins=*",
                f"--user-data-dir={profile_dir}",
                "--window-size=1100,820",
                "--no-first-run",
                "--no-default-browser-check",
                FLOW_PROJECTS_URL,
            ]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            deadline = time.monotonic() + max(30, int(timeout))
            ws_url: Optional[str] = None
            while time.monotonic() < deadline and not session["cancelled"]:
                if proc.poll() is not None:
                    raise RuntimeError("浏览器窗口已关闭，登录未完成")
                try:
                    version = await asyncio.to_thread(
                        _http_get_json, f"http://127.0.0.1:{port}/json/version", 1.5
                    )
                    ws_url = version.get("webSocketDebuggerUrl")
                    if ws_url:
                        break
                except Exception:
                    await asyncio.sleep(0.4)

            if session["cancelled"]:
                return
            if not ws_url:
                raise TimeoutError(f"等待登录超时（超过 {timeout} 秒）")

            client = SimpleCDPClient(ws_url, timeout=10.0)
            await asyncio.to_thread(client.connect)
            session["status"] = "waiting_login"
            session["message"] = "等待用户在 Chrome 中完成 Google 登录..."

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

                on_flow = any(
                    is_flow_page_url(t.get("url", ""))
                    for t in (targets if isinstance(targets, list) else [])
                    if isinstance(t, dict) and t.get("type") == "page"
                )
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
        except asyncio.CancelledError:
            session["status"] = "cancelled"
            session["message"] = "已取消引导登录"
        except Exception as exc:
            debug_logger.log_warning(f"[GUIDED_LOGIN] Session {session_id} failed: {exc}")
            if not session["cancelled"]:
                session["status"] = "failed"
                session["error"] = str(exc)
                session["message"] = f"引导登录失败: {exc}"
        finally:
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
