"""rpcclient enumdomusers / querydispinfo and description-password tagging (fictional data)."""

from foothold import ingest, observe, store, users

ENUM = "user:[administrator] rid:[0x1f4]\nuser:[guest] rid:[0x1f5]\nuser:[mholliday] rid:[0x457]\n"
DISP = (
    "index: 0x1 RID: 0x1f4 acb: 0x00000210 Account: administrator\tName: (null)\tDesc: Built-in account for administering\n"
    "index: 0x2 RID: 0x458 acb: 0x00000210 Account: svc_backup\tName: Backup\tDesc: Temp password: Fict10nal! (change me)\n"
)
NXC_NEW = (
    "SMB         10.0.0.5        445    DC01             -Username-                    -Last PW Set-       -BadPW- -Description-\n"
    "SMB         10.0.0.5        445    DC01             jjones                        2026-03-03 09:00:00 0       pwd=Fict1onal\n"
    "SMB         10.0.0.5        445    DC01             sbrown                        2026-03-03 09:00:00 0       Sales team\n"
    "SMB         10.0.0.5        445    DC01             [*] Enumerated 2 local users: LAB\n"
)


def test_parse_rpcclient():
    rows = dict(users.parse_rpcclient(ENUM + DISP))
    assert set(rows) == {"administrator", "guest", "mholliday", "svc_backup"}
    assert rows["svc_backup"] == ["desc-pw"] and rows["administrator"] == []


def test_desc_detection():
    assert users.desc_has_password("Password: x") and users.desc_has_password("password set to Spring")
    assert users.desc_has_password("初始密碼: abc")
    assert not users.desc_has_password("Built-in account") and not users.desc_has_password("password reset helpdesk")


def test_import_and_observe():
    eng = store.Engagement(name="r", scope=["10.0.0.0/24"])
    assert ingest.detect(ENUM) == "rpcclient"
    line = ingest.ingest_text(eng, ENUM + DISP, "rpc.txt")
    assert "帳號 4" in line and "svc_backup" in line
    ingest.ingest_text(eng, NXC_NEW, "nxc.log")
    tagged = {u["user"] for u in eng.users if "desc-pw" in u.get("tags", [])}
    assert tagged == {"svc_backup", "jjones"}
    obs = [o for o in observe.observe(eng) if o.key == "domain|desc-password"]
    assert obs and "Fict" not in obs[0].detail  # description text itself is not stored
