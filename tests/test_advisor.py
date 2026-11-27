"""next hints (fictional data)."""

from foothold import advisor, store




def test_vhost_hint_lists_known_names():
    eng = store.Engagement(name="v", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.5", hostnames=["app.lab.htb", "bad|name"])
    h.services.append(store.Service(port=80, name="http"))
    eng.hosts.append(h)
    s = [x for x in advisor.suggest(eng) if x.topic_id == "http-vhost"][0]
    assert "app.lab.htb" in s.text and "bad|name" not in s.text
