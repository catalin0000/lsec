"""Shared pytest fixtures for lsec tests."""

import pytest

SAMPLE_NMAP_XML_1 = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="VMware"/>
    <hostnames>
      <hostname name="dc01.corp.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24" method="probed" conf="10"/>
        <script id="http-title" output="Corp Portal"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds" product="Windows Server" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="139">
        <state state="open"/>
        <service name="netbios-ssn" method="table" conf="3"/>
      </port>
      <port protocol="tcp" portid="88">
        <state state="open"/>
        <service name="kerberos-sec" method="probed" conf="10"/>
      </port>
      <port protocol="udp" portid="161">
        <state state="open"/>
        <service name="snmp" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="9999">
        <state state="closed"/>
        <service name="abyss"/>
      </port>
    </ports>
    <os>
      <osmatch name="Microsoft Windows Server 2022" accuracy="98"/>
    </os>
    <hostscript>
      <script id="smb-os-discovery" output="Domain name: corp.local"/>
    </hostscript>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.0.0.99" addrtype="ipv4"/>
  </host>
</nmaprun>
"""

SAMPLE_NMAP_XML_2 = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24" extrainfo="Ubuntu" method="probed" conf="10">
          <cpe>cpe:/a:igor_sysoev:nginx:1.24</cpe>
        </service>
        <script id="http-server-header" output="nginx/1.24"/>
      </port>
      <port protocol="tcp" portid="8443">
        <state state="open"/>
        <service name="https" tunnel="ssl" method="probed" conf="10"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

MALFORMED_XML = "<nmaprun><host><broken>"


@pytest.fixture
def sample_workspace(tmp_path):
    """Create a temporary workspace with two valid Nmap XMLs and one malformed XML."""
    ws = tmp_path / "ws"
    nmap_dir = ws / "scan-outputs" / "nmap-full-openportsonly"
    nmap_dir.mkdir(parents=True)
    (nmap_dir / "scan1.xml").write_text(SAMPLE_NMAP_XML_1, encoding="utf-8")
    (nmap_dir / "scan2.xml").write_text(SAMPLE_NMAP_XML_2, encoding="utf-8")
    (nmap_dir / "broken.xml").write_text(MALFORMED_XML, encoding="utf-8")
    return ws
