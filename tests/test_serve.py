import http.client
import threading

import pytest

from foothold import demo, html_report, serve


@pytest.fixture
def server():
    eng = demo.build()
    srv = serve.make_server(lambda: html_report.render(eng), port=0, refresh=3)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _req(port, method="GET", path="/", host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(method, path, skip_host=True)
    c.putheader("Host", host or f"127.0.0.1:{port}")
    c.endheaders()
    r = c.getresponse()
    body = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, dict(r.getheaders()), body


def test_serves_masked_board_with_refresh(server):
    status, headers, body = _req(server)
    assert status == 200 and "demo-lab" in body
    assert "content='3'" in body and "Pass123" not in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"
    assert _req(server, host=f"localhost:{server}")[0] == 200


def test_rejects_foreign_host_methods_and_paths(server):
    assert _req(server, host="evil.example:80")[0] == 403          # DNS rebinding
    assert _req(server, method="POST")[0] == 405
    assert _req(server, path="/engagement.json")[0] == 404


def test_refuses_non_loopback_bind():
    with pytest.raises(ValueError):
        serve.make_server(lambda: "", host="0.0.0.0", port=0)
    assert serve.is_loopback("::1") and not serve.is_loopback("10.0.0.1")


def test_serves_filterable_preview_board_with_query_params():
    eng = demo.build_preview()
    srv = serve.make_server(serve.render_board(lambda: eng), port=0, refresh=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    try:
        status, headers, body = _req(port, path="/")
        assert status == 200
        assert "meridian-corp-preview" in body
        assert "Meridian!2026" not in body
        assert "FLAG{meridian_dc01_preview_2026}" not in body
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert "<script" not in body

        status, _, filtered = _req(port, path="/?host=10.20.20.10&severity=critical")
        assert status == 200
        findings_sec = filtered.split("id='findings'")[1].split("</section>")[0]
        hosts_sec = filtered.split("id='hosts'")[1].split("</section>")[0]
        assert "特權服務帳號 sql_admin" in findings_sec
        assert "Web 主機暴露 .git 目錄與備份壓縮檔" not in findings_sec
        assert "10.20.20.10" in hosts_sec and "10.20.10.14" not in hosts_sec

        # Untrusted query parameters are safely escaped
        status, _, escaped = _req(port, path="/?host=%3Cscript%3Ealert(1)%3C/script%3E")
        assert status == 200
        assert "<script>alert(1)" not in escaped
        assert "&lt;script&gt;alert(1)" in escaped

        # Unknown paths still rejected even with query string
        assert _req(port, path="/engagement.json?host=10.20.20.10")[0] == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_app_server_serves_masked_json_api_and_static_bundle(tmp_path):
    import json
    eng = demo.build_preview()
    # Populate a fake built webui bundle in tmp_path
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><html><body><div id='root'></div></body></html>", encoding="utf-8")
    (tmp_path / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    srv = serve.make_app_server(lambda: eng, port=0, refresh=0, static_dir=tmp_path)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    try:
        status, headers, body = _req(port, path="/")
        assert status == 200 and "<div id='root'>" in body
        assert "script-src 'self'" in headers["Content-Security-Policy"]
        assert headers["Cache-Control"] == "no-store"

        status, headers, raw = _req(port, path="/api/board")
        assert status == 200
        assert "application/json" in headers["Content-Type"]
        assert "Meridian!2026" not in raw
        assert "FLAG{meridian_dc01_preview_2026}" not in raw
        data = json.loads(raw)
        assert data["engagement"]["name"] == "meridian-corp-preview"
        assert data["engagement"]["masked"] is True
        assert len(data["hosts"]) == 4
        assert len(data["findings"]) == 7

        status, headers, js = _req(port, path="/assets/app.js")
        assert status == 200 and "console.log" in js
        assert "javascript" in headers["Content-Type"]

        # Path traversal and unknown assets must be rejected
        assert _req(port, path="/assets/../index.html")[0] == 404
        assert _req(port, path="/assets/missing.js")[0] == 404
        assert _req(port, host="evil.example:80", path="/api/board")[0] == 403
        assert _req(port, method="POST", path="/api/board")[0] == 405
    finally:
        srv.shutdown()
        srv.server_close()


def test_app_server_falls_back_to_static_html_when_bundle_missing(tmp_path):
    eng = demo.build_preview()
    srv = serve.make_app_server(lambda: eng, port=0, refresh=0, static_dir=tmp_path)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    try:
        status, headers, body = _req(port, path="/")
        assert status == 200 and "meridian-corp-preview" in body
        assert "default-src 'none'; style-src 'unsafe-inline'" == headers["Content-Security-Policy"]
        assert "<script" not in body
    finally:
        srv.shutdown()
        srv.server_close()


