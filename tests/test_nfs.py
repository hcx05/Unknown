"""showmount -e import (fictional host)."""

from foothold import ingest, nfs, nmap, observe, store

OUT = "Export list for 10.0.0.3:\n/mnt/nfs      10.0.0.0/24\n/var/nfs      (everyone)\n"


def test_showmount():
    assert nfs.parse(OUT) == [("10.0.0.3", ["/mnt/nfs 10.0.0.0/24", "/var/nfs (everyone)"])]
    eng = store.Engagement(name="n", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.3\nPORT STATE SERVICE\n111/tcp open rpcbind\n"))
    assert ingest.detect(OUT) == "showmount"
    assert ingest.ingest_text(eng, OUT, "exports.txt") == "showmount:新匯出 2"
    assert ingest.ingest_text(eng, OUT, "exports.txt") == "showmount:新匯出 0"
    assert any(o.title == "NFS 對任意主機匯出" for o in observe.observe(eng))
