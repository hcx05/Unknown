from foothold import observe, users, writeup
from foothold.store import Engagement, Service


def _eng():
    eng = Engagement(name="d", scope=["10.0.0.0/24"])
    dc = eng.host("10.0.0.5", create=True); dc.services.append(Service(port=88, name="kerberos-sec"))
    dc.tags.append("unconstrained-delegation")                     # normal for a DC: no finding
    ws = eng.host("10.0.0.6", create=True); ws.tags.append("unconstrained-delegation")
    users.merge(eng, [("jjones", ["asrep"]), ("old", ["asrep", "disabled"])], "bloodhound")
    eng.policy = {"lockout_threshold": 0, "min_length": 7}
    return eng


def test_directory_findings():
    obs = {o.title: o for o in observe.observe(_eng())}
    assert "jjones" in obs["帳號不需 Kerberos 預驗證"].detail and "old" not in obs["帳號不需 Kerberos 預驗證"].detail
    assert obs["帳號不需 Kerberos 預驗證"].host == "10.0.0.5"
    assert "未設定帳號鎖定" in obs and "密碼最短長度過短" in obs
    assert obs["非 DC 主機啟用無限制委派"].host == "10.0.0.6"
    assert sum(o.title == "非 DC 主機啟用無限制委派" for o in observe.observe(_eng())) == 1
    for t in obs:
        if t in writeup.REMEDIATION or obs[t].kind != "finding":
            continue
        raise AssertionError(f"沒有修補建議:{t}")


def test_good_policy_no_findings():
    eng = Engagement(name="g", scope=["10.0.0.0/24"])
    eng.policy = {"lockout_threshold": 5, "min_length": 12}
    assert observe.observe(eng) == []


def test_cracked_and_llmnr_findings():
    from foothold import ingest, observe, store
    from tests.test_responder import H3
    from tests.test_roast import GETUSERSPNS, TGS
    eng = store.Engagement(name="c", scope=["10.0.0.0/24"], domain="inlanefreight.local")
    ingest.ingest_text(eng, GETUSERSPNS, "spns.txt")
    ingest.ingest_text(eng, TGS + ":Summer2026!\n", "pot")
    ingest.ingest_text(eng, H3 + "\n", "SMB-NTLMv2-SSP-10.0.0.8.txt")
    obs = {o.title: o for o in observe.observe(eng)}
    assert "sqlsvc" in obs["服務帳號弱密碼(Kerberoast 可離線破解)"].detail
    assert "Summer" not in obs["服務帳號弱密碼(Kerberoast 可離線破解)"].detail
    assert "網路啟用 LLMNR/NBT-NS(可被毒化)" in obs
