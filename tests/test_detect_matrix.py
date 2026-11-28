"""Every fixture is detected as exactly its own kind (guards detector ordering)."""

import pytest

from foothold import demo, ingest
from tests import test_dns, test_e4l, test_hashdump, test_ipmi, test_ldif, test_mimikatz, test_msf, test_nfs, test_nuclei, test_odat, test_potfile, test_responder, test_roast, test_rpcclient, test_rustscan, test_smbmap, test_snmp, test_sshaudit, test_users, test_whatweb, test_wpscan
from tests.conftest import NMAP_GREP, NMAP_XML

CASES = [
    ("nmap", NMAP_XML), ("nmap", NMAP_GREP), ("nmap", demo.NMAP_NORMAL), ("rustscan", test_rustscan.OPEN), ("rustscan", test_rustscan.GREP), ("nmap", test_rustscan.PIPED),
    ("web", demo.FEROX), ("nxc", demo.NETEXEC), ("nxc", demo.NETEXEC_SHARES), ("nxc", test_hashdump.NXC_SAM),
    ("kerbrute", demo.KERBRUTE), ("enum4linux-ng", test_e4l.E4L), ("bloodhound", test_users.BH),
    ("nuclei", test_nuclei.JSONL), ("hashdump", test_hashdump.DUMP), ("potfile", test_potfile.POT),
    ("responder", test_responder.H3 + "\n"), ("roast", test_roast.GETUSERSPNS), ("roast", test_roast.SPN_TABLE),
    ("roast", test_roast.ASREP + "\n"), ("ldif", test_ldif.LDIF), ("smbmap", test_smbmap.OLD), ("smbmap", test_smbmap.NEW),
    ("netuser", test_users.NETUSER), ("lookupsid", test_users.LOOKUPSID), ("getadusers", test_users.GETADUSERS), ("net-accounts", test_users.NET_ACCOUNTS), ("ldapdomaindump", test_users.LDD), ("smtp-user-enum", test_users.SMTP_ENUM), ("onesixtyone", test_snmp.OUT), ("showmount", test_nfs.OUT), ("axfr", test_dns.AXFR), ("gobuster-dns", test_dns.GB_DNS), ("dnsenum", test_dns.DNSENUM), ("ipmi", test_ipmi.MSF), ("msf-login", test_msf.OUT), ("hydra", test_msf.HYDRA), ("mimikatz", test_mimikatz.LOGON), ("odat", test_odat.OUT), ("ssh-audit", test_sshaudit.OUT), ("smbclient", test_smbmap.SMBCLIENT), ("snmpwalk", test_snmp.WALK), ("whatweb", test_whatweb.OUT), ("wpscan", test_wpscan.TEXT), ("wpscan", test_wpscan.JSON), ("rpcclient", test_rpcclient.ENUM + test_rpcclient.DISP),
]


@pytest.mark.parametrize("kind,text", CASES, ids=[f"{k}-{i}" for i, (k, _) in enumerate(CASES)])
def test_detect_kind(kind, text):
    assert ingest.detect(text) == kind
