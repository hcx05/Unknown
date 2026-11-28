"""`foothold serve`: a read-only, offline HTML & modern React board on localhost.

Safety: binds to loopback only, rejects requests whose Host header is not
loopback (DNS-rebinding guard), answers GET/HEAD only, never shows secrets
(always masked), and sends a strict CSP. It reads the engagement file on
every request; it never writes anything.
"""

from __future__ import annotations

import inspect
import ipaddress
import json
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, urlsplit

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}
WEBUI_DIR = Path(__file__).resolve().parent / "webui"
_SAFE_ASSET = re.compile(r"^[A-Za-z0-9._-]+$")
_MIME = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".woff2": "font/woff2",
    ".png": "image/png",
}

CSP_STATIC = "default-src 'none'; style-src 'unsafe-inline'"
CSP_APP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'"
)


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


def _accepts_filters(page: Callable) -> bool:
    """True when `page` accepts (host, severity) filter parameters."""
    try:
        sig = inspect.signature(page)
    except (TypeError, ValueError):
        return False
    params = list(sig.parameters.values())
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return True
    positional = [
        p for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    return len(positional) >= 2


def render_board(loader: Callable[[], object]) -> Callable[[str, str], str]:
    """Wrap an engagement loader into a read-only, always-masked filterable page callable."""
    from . import html_report

    def _page(host: str = "", severity: str = "") -> str:
        return html_report.render(
            loader(),
            reveal=False,
            host_filter=host,
            severity_filter=severity,
            server_mode=True,
        )

    return _page


def make_handler(page: Callable[..., str], refresh: int):
    takes_filters = _accepts_filters(page)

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
            parsed = urlsplit(self.path)
            if parsed.path not in ("/", "/index.html"):
                return self._deny(404, "not found")
            qs = parse_qs(parsed.query, keep_blank_values=False)
            host_filter = (qs.get("host") or [""])[0][:128]
            sev_filter = (qs.get("severity") or qs.get("sev") or [""])[0][:32]
            try:
                html = page(host_filter, sev_filter) if takes_filters else page()
            except Exception as e:  # noqa: BLE001 - show the error, keep serving
                return self._deny(500, f"engagement 讀取失敗:{type(e).__name__}")
            if refresh > 0:
                html = html.replace("<head>", f"<head><meta http-equiv='refresh' content='{int(refresh)}'>", 1)
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP_STATIC)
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


def make_app_handler(loader: Callable[[], object], refresh: int, static_dir: Path | None = None):
    """Serve the pre-built offline React + Tailwind board plus /api/board masked JSON.

    Falls back automatically to the zero-JS server-rendered HTML board if static_dir
    does not contain a built index.html.
    """
    from . import board_data

    root = (static_dir or WEBUI_DIR).resolve()
    assets_dir = (root / "assets").resolve()
    fallback_page = render_board(loader)

    class AppHandler(BaseHTTPRequestHandler):
        server_version = "foothold"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _deny(self, code: int, msg: str) -> None:
            body = msg.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send(self, body: bytes, content_type: str, csp: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            if not is_loopback(_host_only(self.headers.get("Host", ""))):
                return self._deny(403, "forbidden host")
            parsed = urlsplit(self.path)
            path = parsed.path

            if path == "/api/board":
                try:
                    payload = board_data.snapshot(loader(), refresh=refresh)
                    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                except Exception as e:  # noqa: BLE001 - report error, keep serving
                    return self._deny(500, f"engagement 讀取失敗:{type(e).__name__}")
                return self._send(body, "application/json; charset=utf-8", "default-src 'none'")

            if path.startswith("/assets/"):
                rel = path[len("/assets/"):]
                if not rel or "/" in rel or "\\" in rel or ".." in rel or not _SAFE_ASSET.match(rel):
                    return self._deny(404, "not found")
                target = (assets_dir / rel).resolve()
                if target.parent != assets_dir or not target.is_file():
                    return self._deny(404, "not found")
                ctype = _MIME.get(target.suffix.lower())
                if not ctype:
                    return self._deny(404, "not found")
                return self._send(target.read_bytes(), ctype, "default-src 'none'")

            if path in ("/", "/index.html"):
                index_file = root / "index.html"
                if index_file.is_file():
                    return self._send(index_file.read_bytes(), "text/html; charset=utf-8", CSP_APP)
                # Fallback to zero-JS HTML report if webui bundle has not been built
                qs = parse_qs(parsed.query, keep_blank_values=False)
                host_filter = (qs.get("host") or [""])[0][:128]
                sev_filter = (qs.get("severity") or qs.get("sev") or [""])[0][:32]
                try:
                    html = fallback_page(host_filter, sev_filter)
                except Exception as e:  # noqa: BLE001
                    return self._deny(500, f"engagement 讀取失敗:{type(e).__name__}")
                if refresh > 0:
                    html = html.replace("<head>", f"<head><meta http-equiv='refresh' content='{int(refresh)}'>", 1)
                return self._send(html.encode("utf-8"), "text/html; charset=utf-8", CSP_STATIC)

            return self._deny(404, "not found")

        do_HEAD = do_GET

        def _no(self):
            self._deny(405, "read-only")

        do_POST = do_PUT = do_DELETE = do_PATCH = _no

    return AppHandler


class _V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def make_server(page: Callable[..., str], host: str = "127.0.0.1", port: int = 8765, refresh: int = 5) -> ThreadingHTTPServer:
    if not is_loopback(host):
        raise ValueError("serve 只綁本機回環位址(127.0.0.1 / ::1):engagement 含敏感資料")
    if ":" in host.strip("[]"):
        return _V6Server((host.strip("[]"), port), make_handler(page, refresh))
    return ThreadingHTTPServer((host, port), make_handler(page, refresh))


def make_app_server(
    loader: Callable[[], object],
    host: str = "127.0.0.1",
    port: int = 8765,
    refresh: int = 5,
    static_dir: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a loopback-only server serving the offline React board and /api/board."""
    if not is_loopback(host):
        raise ValueError("serve 只綁本機回環位址(127.0.0.1 / ::1):engagement 含敏感資料")
    handler = make_app_handler(loader, refresh=refresh, static_dir=static_dir)
    if ":" in host.strip("[]"):
        return _V6Server((host.strip("[]"), port), handler)
    return ThreadingHTTPServer((host, port), handler)
