import json

from foothold import ingest, nuclei, observe, store
from foothold.cli import main
from foothold.store import Service

ROWS = [
    {"template-id": "git-config", "info": {"name": "Git Config Disclosure", "severity": "medium"},
     "type": "http", "host": "http://10.0.0.5", "matched-at": "http://10.0.0.5/.git/config", "ip": "10.0.0.5"},
    {"template-id": "tech-detect", "info": {"name": "Wappalyzer", "severity": "info"},
     "host": "http://10.0.0.5", "matched-at": "http://10.0.0.5/", "ip": "10.0.0.5"},
    {"templateID": "openssh-detect", "info": {"name": "OpenSSH", "severity": "low"}, "host": "10.0.0.5:22", "ip": "10.0.0.5"},
    {"template-id": "x", "info": {"severity": "high"}, "matched-at": "http://10.9.9.9/", "ip": "10.9.9.9"},
    {"template-id": "bad id;rm", "info": {"severity": "high"}, "matched-at": "http://10.0.0.5/"},
    {"template-id": "nohost", "info": {"severity": "high"}, "matched-at": "http://10.0.0.5:8080/", "ip": "10.0.0.5"},
]
JSONL = "\n".join(json.dumps(r) for r in ROWS) + "\nnot json\n"


def test_nuclei_import_and_observe(home):
    main(["new", "Nuc", "--scope", "10.0.0.0/24"])
    eng = store.load("Nuc")
    h = eng.host("10.0.0.5", create=True)
    h.services += [Service(port=80, name="http"), Service(port=22, name="ssh")]
    assert ingest.detect(JSONL) == "nuclei"
    line = ingest.ingest_text(eng, JSONL, "nuclei.jsonl")
    assert "新結果 3" in line and "scope 外 1" in line and "找不到主機/服務 1" in line
    ingest.ingest_text(eng, JSONL, "again")
    assert len(nuclei.results(h.service(80))) == 2
    titles = {o.title: o for o in observe.observe(eng)}
    assert titles["Git Config Disclosure"].severity == "medium" and "需人工確認" in titles["Git Config Disclosure"].detail
    assert "OpenSSH" in titles and "Wappalyzer" not in titles
    assert ingest.detect(json.dumps(ROWS)) == "nuclei"          # -json-export array form
