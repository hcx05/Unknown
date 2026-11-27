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
