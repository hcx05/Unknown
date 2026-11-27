from foothold.cli import main
from foothold.observe import observe
from foothold.store import Engagement, Finding, Service, load


def _eng():
    eng = Engagement(name="o", scope=["10.0.0.0/24"])
    h = eng.host("10.0.0.5", create=True)
    h.services += [
        Service(port=445, name="microsoft-ds", scripts={
            "smb2-security-mode": "3:1:1: \n  Message signing enabled but not required",
            "smb-os-discovery": "OS: Windows Server 2019\n  Domain name: corp.local\n",
        }),
        Service(port=21, name="ftp", scripts={"ftp-anon": "Anonymous FTP login allowed (FTP code 230)"}),
        Service(port=443, name="https", scripts={
            "ssl-cert": "Subject: commonName=web.corp.local\nSubject Alternative Name: DNS:web.corp.local, DNS:dev.corp.local, DNS:*.corp.local, DNS:bad name;rm",
        }),
    ]
    return eng


def test_detects_findings_and_intel():
    obs = {o.key: o for o in observe(_eng())}
    assert "10.0.0.5|smb-signing" in obs and obs["10.0.0.5|smb-signing"].severity == "medium"
    assert "10.0.0.5|21/tcp|ftp-anon" in obs
    assert "domain|corp.local" in obs
    names = {o.action[1] for o in obs.values() if o.action and o.action[0] == "hostname"}
    assert names == {"web.corp.local", "dev.corp.local"}  # wildcard and junk rejected


def test_signing_required_is_quiet():
    eng = Engagement(name="o", scope=["10.0.0.0/24"])
    eng.host("10.0.0.6", create=True).services.append(
        Service(port=445, scripts={"smb2-security-mode": "Message signing enabled and required"}))
    assert observe(eng) == []


def test_existing_finding_and_dismissed_not_reproposed():
    eng = _eng()
    eng.add_finding(Finding(title="SMB 簽章未強制", host="10.0.0.5"))
    eng.dismissed["domain|corp.local"] = "t"
    keys = {o.key for o in observe(eng)}
    assert "10.0.0.5|smb-signing" not in keys and "domain|corp.local" not in keys


def test_cli_accept_and_dismiss(home, capsys):
    from foothold import store
    eng = _eng(); eng.name = "obs"
    store.save(eng); store.set_current("obs")
    assert main(["observe"]) == 0
    out = capsys.readouterr().out
    assert "SMB 簽章未強制" in out and "[intel]" in out
    assert main(["observe", "--accept", "domain|corp.local"]) == 0
    assert load("obs").domain == "corp.local"
    assert main(["observe", "--accept", "10.0.0.5|hostname|dev.corp.local"]) == 0
    assert "dev.corp.local" in load("obs").host("10.0.0.5").hostnames
    assert main(["observe", "--dismiss", "10.0.0.5|21/tcp|ftp-anon"]) == 0
    assert main(["observe", "--accept", "all"]) == 0
    e = load("obs")
    titles = {f.title for f in e.findings}
    assert "SMB 簽章未強制" in titles and "FTP 允許匿名登入" not in titles
    capsys.readouterr()
    main(["observe"])
    assert "沒有新的觀察" in capsys.readouterr().out


def test_gap_nudges_observe():
    from foothold.advisor import gaps
    assert any("foothold observe" in g for g in gaps(_eng()))


def test_simple_rules():
    eng = Engagement(name="o", scope=["10.0.0.0/24"])
    h = eng.host("10.0.0.7", create=True)
    h.services += [
        Service(port=161, proto="udp", name="snmp", scripts={"snmp-sysdescr": "Linux box 5.4"}),
        Service(port=6379, name="redis", scripts={"redis-info": "  Version: 6.0.9\n  Role: master"}),
        Service(port=2049, name="nfs", scripts={"nfs-showmount": "\n  /srv/share *\n"}),
        Service(port=80, name="http", scripts={"http-methods": "Supported Methods: GET PUT\n  Potentially risky methods: PUT"}),
    ]
    titles = {o.title for o in observe(eng)}
    assert {"SNMP 以預設 community 回應", "Redis 未要求認證", "NFS 對任意主機匯出", "HTTP 允許 PUT/DELETE 等危險方法"} <= titles


def test_simple_rules_quiet_cases():
    eng = Engagement(name="o", scope=["10.0.0.0/24"])
    h = eng.host("10.0.0.8", create=True)
    h.services += [
        Service(port=2049, name="nfs", scripts={"nfs-showmount": "\n  /srv/share 10.0.0.0/24\n"}),
        Service(port=80, name="http", scripts={"http-methods": "Supported Methods: GET HEAD POST OPTIONS"}),
        Service(port=6379, name="redis", scripts={"redis-info": ""}),
    ]
    assert observe(eng) == []


def test_git_from_content_discovery():
    from foothold.store import Engagement, Service
    eng = Engagement(name="g", scope=["10.0.0.0/24"])
    s = Service(port=80, name="http")
    s.paths = [{"path": "/.git", "status": 301, "size": 1, "vhost": ""}, {"path": "/.github", "status": 200, "size": 1, "vhost": ""}]
    eng.host("10.0.0.5", create=True).services.append(s)
    obs = [o for o in observe(eng) if o.title == "網站暴露 .git 目錄"]
    assert len(obs) == 1 and "HTTP 301" in obs[0].detail
    s.paths[0]["status"] = 403
    assert not [o for o in observe(eng) if o.title == "網站暴露 .git 目錄"]


def test_plaintext_services_and_new_playbooks():
    from foothold import kb, observe, store
    eng = store.Engagement(name="p", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.9")
    h.services += [store.Service(port=23, name="telnet"), store.Service(port=513, name="login"),
                   store.Service(port=873, name="rsync"), store.Service(port=110, name="pop3")]
    eng.hosts.append(h)
    titles = {o.title for o in observe.observe(eng)}
    assert {"開放明文 Telnet 服務", "開放 R-Services"} <= titles
    assert [kb.for_service(s.port, s.name).key for s in h.services] == ["telnet", "rservices", "rsync", "mail"]


NSE = """Nmap scan report for 10.0.0.7
Host is up.
PORT     STATE SERVICE  VERSION
25/tcp   open  smtp     Postfix smtpd
|_smtp-open-relay: Server is an open relay (16/16 tests)
873/tcp  open  rsync    (protocol version 31)
| rsync-list-modules:
|_  dev            	Dev Tools
3306/tcp open  mysql    MySQL 5.5.5
| mysql-empty-password:
|_  root account has empty password
"""


def test_nse_rules():
    from foothold import ingest, observe, store
    eng = store.Engagement(name="n", scope=["10.0.0.0/24"])
    ingest.ingest_text(eng, NSE, "scan.nmap")
    titles = {o.title for o in observe.observe(eng)}
    assert {"SMTP 開放轉寄", "Rsync 可匿名列出模組", "MySQL 帳號空密碼"} <= titles
