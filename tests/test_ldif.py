"""ldapsearch LDIF user import (fictional directory)."""

import base64

from foothold import ingest, ldif, store

DESC_B64 = base64.b64encode("初始密碼: Fict1onal".encode()).decode()
LDIF = f"""# extended LDIF
#
dn: CN=Jane Jones,CN=Users,DC=lab,DC=local
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: jjones
userAccountControl: 4260352

dn: CN=SQL Service,CN=Users,DC=lab,DC=local
objectClass: user
sAMAccountName: svc_sql
servicePrincipalName: MSSQLSvc/sql01.lab.local:1433
adminCount: 1
description:: {DESC_B64}
userAccountControl: 66048

dn: CN=krbtgt,CN=Users,DC=lab,DC=local
objectClass: user
sAMAccountName: krbtgt
servicePrincipalName: kadmin/changepw
userAccountControl: 514

dn: CN=WS01,CN=Computers,DC=lab,DC=local
objectClass: computer
sAMAccountName: WS01$

dn: CN=Long Name Person,CN=Users,DC=lab,DC=local
objectClass: user
sAMAccountName: lo
 ngname
description: Sales

# search result
"""


def test_parse_tags():
    rows = dict(ldif.parse(LDIF))
    assert rows == {"jjones": ["asrep"], "svc_sql": ["spn", "admincount", "desc-pw"],
                    "krbtgt": ["disabled"], "longname": []}


def test_import():
    eng = store.Engagement(name="l", scope=["10.0.0.0/24"])
    assert ingest.detect(LDIF) == "ldif"
    line = ingest.ingest_text(eng, LDIF, "ldap.ldif")
    assert line.startswith("ldap:帳號 4(新 4)") and "不需預驗證 1" in line and "描述疑似含密碼 1" in line
    assert "Fict1onal" not in str(eng.users)


def test_domain_hint():
    from tests.test_roast import GETUSERSPNS
    assert ingest.domain_hint("ldif", LDIF) == "lab.local"
    assert ingest.domain_hint("roast", GETUSERSPNS) == "inlanefreight.local"
    eng = store.Engagement(name="d", scope=["10.0.0.0/24"])
    assert "foothold set domain lab.local" in ingest.ingest_text(eng, LDIF, "x.ldif")
    eng.domain = "lab.local"
    assert "set domain" not in ingest.ingest_text(eng, LDIF, "x.ldif")
