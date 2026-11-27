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
