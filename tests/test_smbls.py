"""smbclient `recurse ON; ls` import.

LS is the real output of `smbclient //127.0.0.1/public -p 4445 -N -c 'recurse ON; ls'`
against Samba 4.19.5 on a lab container (share contents made up for the test).
"""

import pytest

from foothold import ingest, nxc, smbls, store

LS = """\
  .                                   D        0  Tue Dec 29 05:33:10 2026
  ..                                  D        0  Tue Dec 29 05:33:10 2026
  readme.txt                          N        6  Mon Dec 28 11:36:04 2026
  Old Backups                         D        0  Tue Dec 29 05:33:10 2026
  HR                                  D        0  Tue Dec 29 05:33:10 2026
  IT                                  D        0  Tue Dec 29 05:33:10 2026

\\Old Backups
  .                                   D        0  Tue Dec 29 05:33:10 2026
  ..                                  D        0  Tue Dec 29 05:33:10 2026
  db backup 2021.bak                  N        2  Tue Dec 29 05:33:10 2026

\\HR
  .                                   D        0  Tue Dec 29 05:33:10 2026
  ..                                  D        0  Tue Dec 29 05:33:10 2026
  salaries.xlsx                       N        2  Tue Dec 29 05:33:10 2026

\\IT
  .                                   D        0  Tue Dec 29 05:33:10 2026
  ..                                  D        0  Tue Dec 29 05:33:10 2026
  id_rsa                              N        0  Tue Dec 29 05:33:10 2026
  scripts                             D        0  Tue Dec 29 05:33:10 2026
  creds.kdbx                          N        2  Tue Dec 29 05:33:10 2026
  web.config                          N       34  Tue Dec 29 05:33:10 2026

\\IT\\scripts
  .                                   D        0  Tue Dec 29 05:33:10 2026
  ..                                  D        0  Tue Dec 29 05:33:10 2026
  map-drives.ps1                      N        8  Tue Dec 29 05:33:10 2026

\t\t264212084 blocks of size 1024. 57772336 blocks available
"""
SMBCLIENT_L = (
    "\n\tSharename       Type      Comment\n\t---------       ----      -------\n"
    "\tpublic          Disk      Public docs\n\tbackups         Disk      Nightly backups\n"
    "\tIPC$            IPC       IPC Service (Samba 4.19.5-Ubuntu)\n"
)


def _eng(port=4445):
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.40")
    h.services.append(store.Service(port=port, name="netbios-ssn"))
    eng.hosts.append(h)
    return eng, h


def test_parse_recursive_listing():
    e = smbls.parse(LS)
    files = [x["path"] for x in e if not x["dir"]]
    assert files == ["readme.txt", "Old Backups\\db backup 2021.bak", "HR\\salaries.xlsx",
                     "IT\\id_rsa", "IT\\creds.kdbx", "IT\\web.config", "IT\\scripts\\map-drives.ps1"]
    assert {x["path"] for x in e if x["dir"]} == {"Old Backups", "HR", "IT", "IT\\scripts"}
    assert ingest.detect(LS) == "smbclient-ls" and ingest.detect(SMBCLIENT_L) == "smbclient"


def test_notable_names_only():
    got = dict(smbls.notable(smbls.parse(LS)))
    assert got == {"Old Backups\\db backup 2021.bak": "備份或磁碟映像", "IT\\id_rsa": "私鑰",
                   "IT\\creds.kdbx": "密碼庫", "IT\\web.config": "可能含帳密的設定",
                   "IT\\scripts\\map-drives.ps1": "腳本"}
    names = ["passwords.txt", "my_creds.txt", "Secret.docx", "compass.png", "credit_report.pdf",
             "secretary.docx", "passport.pdf", "Groups.xml"]
    entries = [{"path": n, "size": 1, "dir": False} for n in names] + [{"path": "Passwords", "size": 0, "dir": True}]
    assert [p for p, _ in smbls.notable(entries)] == ["passwords.txt", "my_creds.txt", "Secret.docx", "Groups.xml"]


def test_target():
    assert smbls.target("smb://10.0.0.40:4445/public") == ("10.0.0.40", 4445, "public")
    assert smbls.target("//10.0.0.40/IT$/sub") == ("10.0.0.40", 445, "IT$")
    assert smbls.target("smb://[dead::beef]:4445/x") == ("dead::beef", 4445, "x")
    assert smbls.target("smb://dead::1/x") == ("dead::1", 445, "x")      # no brackets: ':' is not a port
    assert smbls.target("smb://10.0.0.40")[2] == ""


def test_import_marks_read_and_lists_notable():
    eng, h = _eng()
    nxc.add_shares(h, [("public", "LIST", "smbclient -L"), ("backups", "LIST", "smbclient -L")], 4445)
    with pytest.raises(ValueError, match="SHARE"):
        ingest.ingest_text(eng, LS, "ls.txt", base_url="smb://10.0.0.40:4445")
    line = ingest.ingest_text(eng, LS, "ls.txt", base_url="smb://10.0.0.40:4445/public")
    assert line.startswith("smbclient ls:public 有 7 個檔案,記為可讀(READ) ｜ 值得先看 5 個:")
    svc = h.service(4445)
    assert nxc.shares(svc) == [("backups", "LIST", "smbclient -L"), ("public", "READ", "smbclient ls")]
    assert svc.scripts["smb-files public"].splitlines()[0] == "7 個檔案、4 個子資料夾有檔案;值得先看 5 個"
    assert "私鑰:IT\\id_rsa" in svc.scripts["smb-files public"]
    assert [s.port for s in h.services] == [4445]


def test_scope_and_unknown_host():
    eng, _ = _eng()
    assert "不在 scope" in ingest.ingest_text(eng, LS, "ls.txt", base_url="smb://10.9.9.9/public")
    assert "先 import nmap" in ingest.ingest_text(eng, LS, "ls.txt", base_url="smb://10.0.0.41/public")
