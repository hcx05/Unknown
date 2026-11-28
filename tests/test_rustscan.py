"""RustScan output (fictional lab addresses) and the format-drift warning."""

from foothold import ingest, rustscan, store

OPEN = ("\x1b[1;34m.----. .-. .-. .----..---.  .----. .---.   .--.  .-. .-.\x1b[0m\n"
        "The Modern Day Port Scanner.\n"
        "[~] The config file is expected to be at \"/home/u/.rustscan.toml\"\n"
        "Open 10.10.10.5:22\nOpen 10.10.10.5:80\n\x1b[32mOpen 10.10.10.6:445\x1b[0m\nOpen 192.0.2.9:22\n"
        "[~] Starting Script(s)\n")
GREP = "10.10.10.5 -> [22,80,443]\n10.10.10.7 -> [3389]\n"
PIPED = OPEN + ("Nmap scan report for 10.10.10.5\nHost is up.\nPORT   STATE SERVICE VERSION\n"
                "22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu\n80/tcp open  http    nginx 1.18.0\n")


def _eng():
    return store.Engagement(name="t", scope=["10.10.10.0/24"])


def test_parse_open_and_greppable():
    hosts = {h.ip: [s.port for s in h.services] for h in rustscan.parse(OPEN)}
    assert hosts == {"10.10.10.5": [22, 80], "10.10.10.6": [445], "192.0.2.9": [22]}
    hosts = {h.ip: [s.port for s in h.services] for h in rustscan.parse(GREP)}
    assert hosts == {"10.10.10.5": [22, 80, 443], "10.10.10.7": [3389]}


def test_ingest_respects_scope():
    eng = _eng()
    assert ingest.detect(OPEN) == "rustscan"
    line = ingest.ingest_text(eng, OPEN, "rs.txt")
    assert "新主機 2" in line and "新開放埠 3" in line and "scope 外 1" in line
    assert eng.host("192.0.2.9") is None


def test_piped_into_nmap_keeps_nmap_detail():
    eng = _eng()
    assert ingest.detect(PIPED) == "nmap"
    ingest.ingest_text(eng, PIPED, "rs-nmap.txt")
    h = eng.host("10.10.10.5")
    assert {s.port: s.name for s in h.services} == {22: "ssh", 80: "http"}
    assert eng.host("10.10.10.6").service(445) is not None  # only RustScan saw it


def test_drift_warning_only_for_new_content():
    eng = _eng()
    ingest.ingest_text(eng, GREP, "a.txt")
    assert "⚠" not in ingest.ingest_text(eng, GREP, "a.txt")  # plain re-import: quiet
    # detected as nmap greppable but the port field changed shape -> nothing parsed
    changed = "Host: 10.10.10.5 ()\tStatus: Up\nHost: 10.10.10.5 ()\tPorts: 22|open|tcp||ssh\n"
    assert ingest.detect(changed) == "nmap"
    assert "工具新版改了輸出格式" in ingest.ingest_text(eng, changed, "new.gnmap")


def test_not_confused_with_other_text():
    assert not rustscan.looks_like("/admin (Status: 301) [--> http://10.10.10.5/admin/]\n")
    assert not rustscan.looks_like("Open the door 10.10.10.5\n")
