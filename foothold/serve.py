"""`foothold serve`: a read-only, auto-refreshing HTML board on localhost.

Safety: binds to loopback only, rejects requests whose Host header is not
loopback (DNS-rebinding guard), answers GET/HEAD only, never shows secrets
(always masked), and sends a strict CSP. It reads the engagement file on
every request; it never writes anything.
"""

from __future__ import annotations

import ipaddress
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}


def is_loopback(host: str) -> bool:
    h = host.strip().lower()
    if h in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(h.strip("[]")).is_loopback
    except ValueError:
        return False


def _host_only(header: str) -> str:
    header = header.strip()
    if header.startswith("["):  # [::1]:8765
        return header.split("]")[0] + "]"
    return header.rsplit(":", 1)[0] if header.count(":") == 1 else header


def make_handler(page: Callable[[], str], refresh: int):
    class Handler(BaseHTTPRequestHandler):
        server_version = "foothold"
        sys_version = ""

        def log_message(self, fmt, *args):  # keep the terminal quiet
            pass

        def _deny(self, code: int, msg: str) -> None:
            body = msg.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            if not is_loopback(_host_only(self.headers.get("Host", ""))):
                return self._deny(403, "forbidden host")
            if self.path not in ("/", "/index.html"):
                return self._deny(404, "not found")
            try:
                html = page()
            except Exception as e:  # noqa: BLE001 - show the error, keep serving
                return self._deny(500, f"engagement 讀取失敗:{type(e).__name__}")
            if refresh > 0:
                html = html.replace("<head>", f"<head><meta http-equiv='refresh' content='{int(refresh)}'>", 1)
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

        def _no(self):
            self._deny(405, "read-only")

        do_POST = do_PUT = do_DELETE = do_PATCH = _no

    return Handler


class _V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def make_server(page: Callable[[], str], host: str = "127.0.0.1", port: int = 8765, refresh: int = 5) -> ThreadingHTTPServer:
    if not is_loopback(host):
        raise ValueError("serve 只綁本機回環位址(127.0.0.1 / ::1):engagement 含敏感資料")
    if ":" in host.strip("[]"):
        return _V6Server((host.strip("[]"), port), make_handler(page, refresh))
    return ThreadingHTTPServer((host, port), make_handler(page, refresh))
