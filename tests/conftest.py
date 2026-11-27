import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture()
def home(tmp_path, monkeypatch):
    d = tmp_path / "engagements"
    monkeypatch.setenv("FOOTHOLD_HOME", str(d))
    monkeypatch.delenv("FOOTHOLD_ENGAGEMENT", raising=False)
    return d


NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.10.10.5" addrtype="ipv4"/>
    <hostnames><hostname name="dc01.inlanefreight.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds" product="Samba" version="4.6"/>
        <script id="smb-os-discovery" output="OS: Windows Server 2019"/>
      </port>
      <port protocol="tcp" portid="88">
        <state state="open"/><service name="kerberos-sec"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/><service name="http" product="nginx"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.10.10.9" addrtype="ipv4"/>
  </host>
</nmaprun>
"""

NMAP_GREP = """# Nmap
Host: 10.10.10.5 (dc01.inlanefreight.local)\tStatus: Up
Host: 10.10.10.5 (dc01.inlanefreight.local)\tPorts: 22/open/tcp//ssh//OpenSSH 8.2/, 445/open/tcp//microsoft-ds///\tIgnored
"""
