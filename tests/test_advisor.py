"""next hints (fictional data)."""

from foothold import advisor, store




def test_vhost_hint_lists_known_names():
    eng = store.Engagement(name="v", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.5", hostnames=["app.lab.htb", "bad|name"])
    h.services.append(store.Service(port=80, name="http"))
    eng.hosts.append(h)
    s = [x for x in advisor.suggest(eng) if x.topic_id == "http-vhost"][0]
    assert "app.lab.htb" in s.text and "bad|name" not in s.text


def test_imports_map_names_real_topics():
    from foothold import kb
    ids = {t.id for pb in kb.PLAYBOOKS for t in pb.topics}
    assert set(advisor.IMPORTS) <= ids


def test_next_shows_importable_tools(tmp_path, monkeypatch, capsys):
    from foothold.cli import main
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    main(["new", "n", "--scope", "10.0.0.0/24"])
    gn = tmp_path / "s.gnmap"
    gn.write_text("Host: 10.0.0.5 ()\tPorts: 80/open/tcp//http//Apache//\n")
    main(["import", str(gn)])
    capsys.readouterr()
    main(["next"])
    assert "輸出可 import:WhatWeb" in capsys.readouterr().out
    main(["next", "-q"])
    assert "輸出可 import" not in capsys.readouterr().out


def test_milestone_reuse_and_bloodhound_gaps():
    from foothold import advisor, store
    from foothold.store import Credential
    eng = store.Engagement(name="m", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.add_cred(Credential(user="a", secret="dup", valid_on=["10.0.0.5:smb"]))
    eng.add_cred(Credential(user="b", secret="dup", valid_on=["10.0.0.6:smb"]))
    g = advisor.gaps(eng)
    assert any("密碼重用" in x for x in g)
    assert not any("BloodHound" in x for x in g)  # creds carry no domain -> no bloodhound nudge
    # bloodhound gate needs a valid domain cred
    eng2 = store.Engagement(name="m2", scope=["10.0.0.0/24"], domain="lab.htb")
    eng2.add_cred(Credential(user="svc", domain="lab.htb", secret="x", valid_on=["10.0.0.5:smb"]))
    assert any("BloodHound" in x for x in advisor.gaps(eng2))
    eng2.users.append({"user": "adm", "tags": ["admincount"]})
    assert not any("BloodHound" in x for x in advisor.gaps(eng2))


def test_spray_budget_in_suggestion():
    from foothold import advisor, store
    from foothold.store import Host, Service
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.users.append({"user": "alice"})
    eng.policy.update({"lockout_threshold": 5, "lockout_reset": "30 minutes"})
    h = Host(ip="10.0.0.5")
    h.services.append(Service(port=88, name="kerberos"))
    eng.hosts.append(h)
    sug = advisor.suggest(eng)
    spray = [s for s in sug if s.topic_id == "krb-spray"]
    assert spray and "最多試 4 次" in spray[0].text


def test_domain_owned_gap_after_ntds():
    from foothold import advisor, store
    eng = store.Engagement(name="d", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.log("匯出整個網域雜湊庫(NTDS/DCSync):50 筆帳號雜湊", kind="milestone")
    assert any("網域雜湊庫已拿下" in x for x in advisor.gaps(eng))


def test_roast_etype_breakdown_in_hint():
    from foothold import advisor, store
    from foothold.store import Credential, Host, Service
    eng = store.Engagement(name="k", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.users.append({"user": "svc", "tags": ["spn"]})
    eng.add_cred(Credential(user="svc", kind="krb5tgs", secret="$krb5tgs$23$*svc$LAB$MSSQL*$aa$bb"))
    eng.add_cred(Credential(user="u", secret="p", valid_on=["10.0.0.5:smb"]))
    h = Host(ip="10.0.0.5")
    h.services.append(Service(port=88, name="kerberos"))
    eng.hosts.append(h)
    roast = [s for s in advisor.suggest(eng) if s.topic_id == "krb-roast"]
    assert roast and "RC4 1(易破)" in roast[0].text


def test_roast_prioritises_privileged_accounts():
    from foothold import advisor, store
    from foothold.store import Credential, Host, Service
    eng = store.Engagement(name="p", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.users += [{"user": "svc", "tags": ["spn"]}, {"user": "sqladmin", "tags": ["spn", "admincount"]}]
    h = Host(ip="10.0.0.5")
    h.services.append(Service(port=88, name="kerberos"))
    eng.hosts.append(h)
    eng.add_cred(Credential(user="u", secret="p", valid_on=["10.0.0.5:smb"]))
    roast = [s for s in advisor.suggest(eng) if s.topic_id == "krb-roast"][0]
    assert "特權帳號優先:sqladmin" in roast.text


def test_uncracked_gap_flags_rc4_first():
    from foothold import advisor, store
    from foothold.store import Credential
    eng = store.Engagement(name="u", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.add_cred(Credential(user="svc1", kind="krb5tgs", secret="$krb5tgs$23$*svc1$LAB$x*$aa$bb"))
    eng.add_cred(Credential(user="svc2", kind="krb5tgs", secret="$krb5tgs$18$svc2$LAB$*x*$aa$bb"))
    hit = [x for x in advisor.gaps(eng) if "還沒破解" in x][0]
    assert "其中 1 個是 RC4(優先破:svc1)" in hit
