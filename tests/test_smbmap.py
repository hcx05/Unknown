"""smbmap share listings (fictional host and shares)."""

from foothold import ingest, nxc, observe, smbmap, store

OLD = (
    "[+] Guest session   \tIP: 10.0.0.5:445\tName: dc01.lab.local\n"
    "        Disk                                                  \tPermissions\tComment\n"
    "\t----                                                  \t-----------\t-------\n"
    "\tADMIN$                                            \tNO ACCESS\tRemote Admin\n"
    "\tIPC$                                              \tREAD ONLY\tRemote IPC\n"
    "\tDept Share                                        \tREAD, WRITE\tTeam files\n"
    "\t.\\Dept Share\\*\n"
    "\tdr--r--r--                0 Mon Jan  1 10:00:00 2026\t.\n"
)
NEW = (
    "    ________  ___      ___  _______   ___      ___       __         _______\n"
    "[*] Detected 1 hosts serving SMB\n"
    "[*] Established 1 SMB connections(s) and 1 authenticated session(s)\n\n"
    "[+] IP: 10.0.0.6:445\tName: ws01.lab.local      \tStatus: Authenticated\n"
    "\tDisk                                                  \tPermissions\tComment\n"
    "\t----                                                  \t-----------\t-------\n"
    "\tC$                                                \tNO ACCESS\tDefault share\n"
    "\tBackups                                           \tREAD ONLY\t\n"
    "[+] IP: 10.9.9.9:445\tName: out.lab.local\tStatus: NULL Session\n"
    "\tDisk  \tPermissions\tComment\n"
    "\tpub                                               \tREAD ONLY\t\n"
)


def _eng():
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    for ip in ("10.0.0.5", "10.0.0.6"):
        h = store.Host(ip=ip)
        h.services.append(store.Service(port=445, name="microsoft-ds"))
        eng.hosts.append(h)
    return eng


def test_parse_old_and_new():
    blocks = smbmap.parse(OLD + NEW)
    assert [b["ip"] for b in blocks] == ["10.0.0.5", "10.0.0.6", "10.9.9.9"]
    assert blocks[0]["shares"] == [("ADMIN$", "", "guest"), ("IPC$", "READ", "guest"), ("Dept Share", "READ,WRITE", "guest")]
    assert blocks[1]["shares"][1] == ("Backups", "READ", "?")
    assert blocks[2]["shares"] == [("pub", "READ", nxc.ANON)]


def test_import_and_observe():
    eng = _eng()
    assert ingest.detect(OLD) == "smbmap"
    line = ingest.ingest_text(eng, OLD + NEW, "smbmap.txt")
    assert line.startswith("smbmap:share 5") and "略過 scope 外 1" in line
    assert ("Dept Share", "READ,WRITE", "guest") in nxc.shares(eng.host("10.0.0.5").service(445))
    titles = {o.title for o in observe.observe(eng)}
    assert any("可寫" in t for t in titles)
    assert "share 0" in ingest.ingest_text(eng, OLD, "again.txt")  # idempotent


def test_control_chars_rejected():
    text = OLD.replace("Dept Share", "Bad\x07Share")
    names = [n for n, _, _ in smbmap.parse(text)[0]["shares"]]
    assert "Bad\x07Share" not in names and "IPC$" in names


SMBCLIENT = (
    "\n"
    "\tSharename       Type      Comment\n"
    "\t---------       ----      -------\n"
    "\tprint$          Disk      Printer Drivers\n"
    "\tsambashare      Disk      Lab SMB v3.1\n"
    "\tIPC$            IPC       IPC Service (Lab SMB server (Samba, Ubuntu))\n"
    "SMB1 disabled -- no workgroup available\n"
)


def test_smbclient_list():
    import pytest
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.40")
    h.services.append(store.Service(port=445, name="microsoft-ds"))
    eng.hosts.append(h)
    assert ingest.detect(SMBCLIENT) == "smbclient"
    with pytest.raises(ValueError, match="--url"):
        ingest.ingest_text(eng, SMBCLIENT, "l.txt")
    line = ingest.ingest_text(eng, SMBCLIENT, "l.txt", base_url="smb://10.0.0.40")
    assert "列出 3 個 share" in line and "sambashare" in line
    assert ("sambashare", "LIST", "smbclient -L") in nxc.shares(h.service(445))
    # a listing says nothing about read/write: no share findings
    assert not [o for o in observe.observe(eng) if "share" in o.title]
    assert "不在 scope" in ingest.ingest_text(eng, SMBCLIENT, "l.txt", base_url="//10.9.9.9")


def test_target_from_file_name():
    assert smbmap.target_from_name("snmpwalk_10.0.0.5.txt") == "10.0.0.5"
    assert smbmap.target_from_name("smb-10_0_0_7.log") == "10.0.0.7"
    assert smbmap.target_from_name("v1.2.3.4.5.txt") == ""
    assert smbmap.target_from_name("shares.txt") == ""
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.40")
    h.services.append(store.Service(port=445, name="microsoft-ds"))
    eng.hosts.append(h)
    assert "列出 3 個 share" in ingest.ingest_text(eng, SMBCLIENT, "shares_10.0.0.40.txt")


def test_import_from_stdin(tmp_path, monkeypatch, capsys):
    import io
    from foothold.cli import main
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    main(["new", "st", "--scope", "10.0.0.0/24"])
    monkeypatch.setattr("sys.stdin", io.StringIO("Host: 10.0.0.40 ()\tPorts: 445/open/tcp//microsoft-ds//\n"))
    assert main(["import", "-"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO(SMBCLIENT))
    assert main(["import", "-", "--name", "shares_10.0.0.40"]) == 0
    out = capsys.readouterr().out
    assert "匯入 stdin — nmap" in out and "列出 3 個 share" in out
    monkeypatch.setattr("sys.stdin", io.StringIO(SMBCLIENT))
    assert main(["import", "-"]) == 1   # no target anywhere


def test_smbclient_url_port():
    """`smbclient -L //IP -p 4445` 的輸出沒有埠；`--url smb://IP:4445` 要把 share 掛到 4445/tcp。"""
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.40")
    h.services.append(store.Service(port=4445, name="netbios-ssn"))
    eng.hosts.append(h)
    ingest.ingest_text(eng, SMBCLIENT, "l.txt", base_url="smb://10.0.0.40:4445")
    assert [s.port for s in h.services] == [4445]
    assert ("sambashare", "LIST", "smbclient -L") in nxc.shares(h.service(4445))
