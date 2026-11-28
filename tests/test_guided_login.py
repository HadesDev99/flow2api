"""Tests for guided Google Flow login helpers, CDP client, and admin endpoints."""

import asyncio
import json
import shutil
import subprocess
import tempfile
import time

import httpx
import pytest
from fastapi import FastAPI

from src.api import admin
from src.services.browser_cookie_utils import validate_flow_cookie_storage
from src.services.guided_login import (
    SimpleCDPClient,
    allocate_ephemeral_port,
    detect_chrome_binary,
    filter_and_normalize_cdp_cookies,
    is_flow_page_url,
)


def _http_get_json(url: str):
    import urllib.request

    with urllib.request.urlopen(url, timeout=2.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_filter_and_normalize_cdp_cookies_accepts_valid_flow_and_google_cookies():
    raw = [
        {
            "name": "OSID",
            "value": "osid-val",
            "domain": "flow.google.com",
            "path": "/",
            "secure": True,
            "httpOnly": True,
            "sameSite": "Lax",
        },
        {
            "name": "SID",
            "value": "sid-val",
            "domain": ".google.com",
            "path": "/",
            "secure": True,
            "httpOnly": False,
            "expires": 1900000000,
        },
        {
            "name": "OTHER",
            "value": "ignored",
            "domain": ".example.com",
            "path": "/",
        },
        {
            "name": "PARTITIONED",
            "value": "ignored",
            "domain": ".google.com",
            "partitionKey": {"topLevelSite": "https://flow.google.com"},
        },
    ]
    normalized, ok = filter_and_normalize_cdp_cookies(raw)
    assert ok is True
    assert [c["name"] for c in normalized] == ["OSID", "SID"]
    assert normalized[0]["hostOnly"] is True
    assert normalized[1]["hostOnly"] is False
    assert normalized[1]["expires"] == 1900000000.0
    header = validate_flow_cookie_storage(json.dumps(normalized))
    assert "OSID=osid-val" in header
    assert "SID=sid-val" in header


def test_filter_and_normalize_cdp_cookies_rejects_incomplete_sets():
    missing_osid, ok1 = filter_and_normalize_cdp_cookies(
        [{"name": "SID", "value": "x", "domain": ".google.com"}]
    )
    assert ok1 is False
    assert len(missing_osid) == 1

    missing_sid, ok2 = filter_and_normalize_cdp_cookies(
        [{"name": "__Secure-OSID", "value": "x", "domain": "flow.google.com"}]
    )
    assert ok2 is False
    assert len(missing_sid) == 1


def test_is_flow_page_url():
    assert is_flow_page_url("https://flow.google.com/projects") is True
    assert is_flow_page_url("https://accounts.google.com/v3/signin") is False
    assert is_flow_page_url("http://flow.google.com/projects") is False


def test_guided_login_endpoints():
    app = FastAPI()
    app.include_router(admin.router)
    app.dependency_overrides[admin.verify_admin_token] = lambda: "test-session"

    async def check():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:
            caps = await client.get("/api/tokens/guided-login/capabilities")
            assert caps.status_code == 200
            data = caps.json()
            assert data["success"] is True
            assert "available" in data
            assert "in_docker" in data

            missing = await client.get("/api/tokens/guided-login/status/nonexistent")
            assert missing.status_code == 404

    asyncio.run(check())


def test_simple_cdp_client_against_headless_chrome():
    chrome = detect_chrome_binary()
    if not chrome:
        pytest.skip("Local Google Chrome binary not found")

    profile_dir = tempfile.mkdtemp(prefix="flow2api-cdp-test-")
    port = allocate_ephemeral_port()
    proc = subprocess.Popen(
        [
            chrome,
            "--headless=new",
            "--disable-gpu",
            f"--remote-debugging-port={port}",
            "--remote-allow-origins=*",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    client = None
    try:
        ws_url = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                version = _http_get_json(f"http://127.0.0.1:{port}/json/version")
                ws_url = version.get("webSocketDebuggerUrl")
                if ws_url:
                    break
            except Exception:
                time.sleep(0.25)
        assert ws_url
        client = SimpleCDPClient(ws_url, timeout=5.0)
        client.connect()
        res = client.call("Storage.getCookies")
        assert isinstance(res, dict)
        assert "cookies" in res
    finally:
        if client is not None:
            client.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(profile_dir, ignore_errors=True)
