#!/usr/bin/env python3
"""Guided Google Flow sign-in helper for Flow2API (pure Python stdlib).

Opens an isolated temporary Google Chrome window on https://flow.google.com/projects,
waits for you to sign in manually, captures the resulting Google/Flow cookies over
Chrome DevTools Protocol (CDP), and pushes them into your local Flow2API server.
"""

from __future__ import annotations

import argparse
import base64
import getpass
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


def detect_chrome_binary(explicit_path: Optional[str] = None) -> Optional[str]:
    candidates: List[str] = []
    if explicit_path:
        candidates.append(explicit_path.strip())
    if os.environ.get("FLOW2API_GUIDED_LOGIN_CHROME"):
        candidates.append(os.environ["FLOW2API_GUIDED_LOGIN_CHROME"].strip())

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
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def is_flow_page_url(url: str) -> bool:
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
            or (domain.startswith(".") and "flow.google.com".endswith(domain_host))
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

            if opcode == 0x8:
                raise EOFError("CDP WebSocket closed by Chrome")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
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


def http_json(
    url: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
) -> Tuple[int, Any]:
    body = None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(raw)
        except Exception:
            return err.code, {"detail": raw}


def admin_login(base_url: str, username: str, password: str) -> str:
    status, data = http_json(
        f"{base_url.rstrip('/')}/api/admin/login",
        method="POST",
        payload={"username": username, "password": password},
        headers={"Accept-Language": "vi"},
    )
    if status != 200 or not isinstance(data, dict) or not data.get("token"):
        detail = data.get("detail") if isinstance(data, dict) else str(data)
        raise RuntimeError(f"Đăng nhập quản trị thất bại (HTTP {status}): {detail}")
    return str(data["token"])


def admin_logout(base_url: str, admin_token: str) -> None:
    try:
        http_json(
            f"{base_url.rstrip('/')}/api/admin/logout",
            method="POST",
            headers={"Authorization": f"Bearer {admin_token}"},
            timeout=5.0,
        )
    except Exception:
        pass


def push_cookies_to_flow2api(
    base_url: str,
    admin_token: str,
    cookies: List[Dict[str, Any]],
    email: Optional[str] = None,
    remark: Optional[str] = None,
) -> Tuple[bool, str]:
    base = base_url.rstrip("/")
    headers = {
        "Authorization": f"Bearer {admin_token}",
        "Accept-Language": "vi",
    }
    cookies_json = json.dumps(cookies, ensure_ascii=False, separators=(",", ":"))
    payload: Dict[str, Any] = {
        "protocol_mode": "protocol",
        "google_cookies": cookies_json,
        "login_account": email.strip().lower() if email else None,
        "remark": remark.strip() if remark else None,
        "auto_refresh_enabled": True,
        "refresh_interval_minutes": 30,
    }
    status, data = http_json(f"{base}/api/tokens", method="POST", payload=payload, headers=headers, timeout=60.0)
    if status == 200 and isinstance(data, dict) and data.get("success"):
        tok = data.get("token") or {}
        return False, (
            f"Đã thêm tài khoản {tok.get('email') or email or '(tự nhận diện)'} "
            f"(Credits: {tok.get('credits', 0)}, Project: {tok.get('project_id') or '-'})"
        )

    detail = data.get("detail") if isinstance(data, dict) else str(data)
    if status == 400 and detail and ("已存在" in str(detail) or "tồn tại" in str(detail).lower() or "exists" in str(detail).lower()):
        match = re.search(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", str(detail))
        target_email = (match.group(1).lower() if match else (email.strip().lower() if email else ""))
        list_status, tokens_list = http_json(f"{base}/api/tokens", method="GET", headers=headers, timeout=15.0)
        if list_status == 200 and isinstance(tokens_list, list):
            matched = next(
                (
                    row
                    for row in tokens_list
                    if isinstance(row, dict)
                    and (
                        str(row.get("email") or "").lower() == target_email
                        or str(row.get("login_account") or "").lower() == target_email
                    )
                ),
                None,
            )
            if matched and matched.get("id") is not None:
                update_payload: Dict[str, Any] = {
                    "protocol_mode": "protocol",
                    "google_cookies": cookies_json,
                    "login_account": target_email or matched.get("email"),
                    "auto_refresh_enabled": True,
                }
                if remark:
                    update_payload["remark"] = remark.strip()
                up_status, up_data = http_json(
                    f"{base}/api/tokens/{matched['id']}",
                    method="PUT",
                    payload=update_payload,
                    headers=headers,
                    timeout=60.0,
                )
                if up_status == 200 and isinstance(up_data, dict) and up_data.get("success"):
                    return True, f"Đã cập nhật Cookie mới cho tài khoản {target_email or matched.get('email')}"
                up_detail = up_data.get("detail") if isinstance(up_data, dict) else str(up_data)
                raise RuntimeError(f"Cập nhật tài khoản thất bại (HTTP {up_status}): {up_detail}")

    raise RuntimeError(f"Thêm tài khoản thất bại (HTTP {status}): {detail}")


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


def run_guided_login(args: argparse.Namespace) -> int:
    chrome_path = detect_chrome_binary(args.chrome)
    if not chrome_path:
        print("❌ Không tìm thấy Google Chrome trên máy. Hãy truyền đường dẫn qua --chrome.", file=sys.stderr)
        return 1

    password = args.password
    if password is None:
        password = os.environ.get("FLOW2API_ADMIN_PASSWORD")
    if password is None:
        password = "admin"

    print(f"🔐 Đang kết nối tới Flow2API tại {args.base_url} ...")
    try:
        admin_token = admin_login(args.base_url, args.username, password)
    except RuntimeError as exc:
        if not args.password and "FLOW2API_ADMIN_PASSWORD" not in os.environ:
            print(f"⚠️ {exc}")
            entered = getpass.getpass(f"Nhập mật khẩu quản trị cho '{args.username}': ")
            admin_token = admin_login(args.base_url, args.username, entered)
        else:
            raise

    profile_dir = tempfile.mkdtemp(prefix="flow2api-guided-")
    port = allocate_ephemeral_port()
    proc: Optional[subprocess.Popen] = None
    client: Optional[SimpleCDPClient] = None

    try:
        print(f"🌐 Đang mở cửa sổ Chrome tạm thời (hồ sơ cá nhân của bạn không bị ảnh hưởng)...")
        proc = subprocess.Popen(
            [
                chrome_path,
                f"--remote-debugging-port={port}",
                "--remote-allow-origins=*",
                f"--user-data-dir={profile_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                FLOW_PROJECTS_URL,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        deadline = time.monotonic() + args.timeout
        ws_url: Optional[str] = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                print("❌ Cửa sổ Chrome đã bị đóng trước khi hoàn tất đăng nhập.", file=sys.stderr)
                return 1
            try:
                _, version = http_json(f"http://127.0.0.1:{port}/json/version", timeout=1.5)
                if isinstance(version, dict) and version.get("webSocketDebuggerUrl"):
                    ws_url = version["webSocketDebuggerUrl"]
                    break
            except Exception:
                time.sleep(0.4)

        if not ws_url:
            print("❌ Không thể kết nối Chrome DevTools Protocol.", file=sys.stderr)
            return 1

        client = SimpleCDPClient(ws_url, timeout=10.0)
        client.connect()

        print("")
        print("👉 Hãy đăng nhập tài khoản Google của bạn trong cửa sổ Chrome vừa mở.")
        print("👉 Sau khi đăng nhập xong và thấy trang flow.google.com/projects tải xong, script sẽ tự lấy Cookie và đóng cửa sổ.")
        print("")

        captured: Optional[List[Dict[str, Any]]] = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                print("❌ Cửa sổ Chrome đã bị đóng trước khi đăng nhập xong.", file=sys.stderr)
                return 1

            _, targets = http_json(f"http://127.0.0.1:{port}/json/list", timeout=1.5)
            on_flow = any(
                is_flow_page_url(t.get("url", ""))
                for t in (targets if isinstance(targets, list) else [])
                if isinstance(t, dict) and t.get("type") == "page"
            )
            if on_flow:
                res = client.call("Storage.getCookies")
                cookies, ok = filter_and_normalize_cdp_cookies(res.get("cookies") or [])
                if ok:
                    time.sleep(2.0)
                    res2 = client.call("Storage.getCookies")
                    cookies2, ok2 = filter_and_normalize_cdp_cookies(res2.get("cookies") or [])
                    captured = cookies2 if ok2 else cookies
                    break
            time.sleep(2.0)

        if not captured:
            print(f"❌ Hết thời gian chờ ({args.timeout}s) mà chưa thấy đăng nhập thành công trên flow.google.com.", file=sys.stderr)
            return 1

        print(f"📦 Đã thu thập {len(captured)} cookie hợp lệ. Đang nạp tài khoản vào Flow2API...")
        _, msg = push_cookies_to_flow2api(
            args.base_url,
            admin_token,
            captured,
            email=args.email,
            remark=args.remark,
        )
        print(f"✅ {msg}")

        h_status, h_data = http_json(f"{args.base_url.rstrip('/')}/health", timeout=5.0)
        if h_status == 200 and isinstance(h_data, dict):
            print(
                f"📊 Trạng thái server: active_tokens={h_data.get('active_tokens')}/{h_data.get('total_tokens')}"
            )
        return 0
    finally:
        if client is not None:
            client.close()
        if proc is not None:
            _terminate_process(proc)
        shutil.rmtree(profile_dir, ignore_errors=True)
        admin_logout(args.base_url, admin_token)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Mở Chrome tạm để đăng nhập Google Flow và tự động nạp Cookie vào Flow2API."
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:38000",
        help="Địa chỉ server Flow2API (mặc định: http://localhost:38000)",
    )
    parser.add_argument(
        "--username",
        default="admin",
        help="Tên đăng nhập quản trị Flow2API (mặc định: admin)",
    )
    parser.add_argument(
        "--password",
        default=None,
        help="Mật khẩu quản trị Flow2API (mặc định lấy từ FLOW2API_ADMIN_PASSWORD hoặc 'admin')",
    )
    parser.add_argument(
        "--email",
        default=None,
        help="Gợi ý email tài khoản Google (không bắt buộc)",
    )
    parser.add_argument(
        "--remark",
        default=None,
        help="Ghi chú cho tài khoản (không bắt buộc)",
    )
    parser.add_argument(
        "--chrome",
        default=None,
        help="Đường dẫn tới file chạy Google Chrome (tự nhận diện nếu bỏ trống)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Thời gian chờ tối đa tính bằng giây (mặc định: 300)",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return run_guided_login(args)
    except KeyboardInterrupt:
        print("\n⚠️ Đã hủy thao tác theo yêu cầu.")
        return 130
    except Exception as exc:
        print(f"❌ Lỗi: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
