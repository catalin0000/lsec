"""Tests for modules.parser."""

import json

from modules.parser import deduplicate_services, parse_nmap, parse_nmap_xml


def test_parse_nmap_xml_extracts_scripts_cpes_method_and_mac(sample_workspace):
    xml1 = sample_workspace / "scan-outputs" / "nmap-full-openportsonly" / "scan1.xml"
    hosts_meta, services = parse_nmap_xml(str(xml1))

    assert "10.0.0.10" in hosts_meta
    assert "10.0.0.99" not in hosts_meta  # host is down
    assert hosts_meta["10.0.0.10"]["mac"] == "00:11:22:33:44:55"
    assert hosts_meta["10.0.0.10"]["vendor"] == "VMware"
    assert "smb-os-discovery" in hosts_meta["10.0.0.10"]["scripts"]

    ssh = next(s for s in services if s["port"] == 22)
    assert ssh["method"] == "probed"
    assert "cpe:/a:openbsd:openssh:8.9p1" in ssh["cpes"]

    http = next(s for s in services if s["port"] == 80)
    assert http["scripts"]["http-title"] == "Corp Portal"
    assert all(s["port"] != 9999 for s in services)  # closed port excluded


def test_parse_nmap_deduplicates_and_handles_malformed(sample_workspace):
    # Add hosts-map.json to test hostname enrichment
    hosts_map = {"ip_to_hostnames": {"10.0.0.10": ["extra.corp.local"]}, "hostname_to_ips": {}}
    (sample_workspace / "hosts-map.json").write_text(json.dumps(hosts_map), encoding="utf-8")

    data = parse_nmap(workspace_dir=str(sample_workspace), probe=False)
    assert data["host_count"] == 1
    # Ports from scan1 (22, 80, 445, 139, 88, 161/udp) + scan2 (80 dup, 8443) = 7 unique services
    assert data["service_count"] == 7
    assert "extra.corp.local" in data["hosts"]["10.0.0.10"]["hostnames"]

    http = next(s for s in data["services"] if s["port"] == 80)
    assert "http-title" in http["scripts"]
    assert "http-server-header" in http["scripts"]
    assert "cpe:/a:igor_sysoev:nginx:1.24" in http["cpes"]
    assert (sample_workspace / "parsed.json").is_file()


def test_deduplicate_services_merges_fields():
    s1 = {"host": "1.1.1.1", "port": 80, "protocol": "tcp", "service": "unknown", "product": "", "cpes": [], "scripts": {"a": "1"}}
    s2 = {"host": "1.1.1.1", "port": 80, "protocol": "tcp", "service": "http", "product": "nginx", "cpes": ["cpe:1"], "scripts": {"b": "2"}}
    merged = deduplicate_services([s1, s2])
    assert len(merged) == 1
    assert merged[0]["service"] == "http"
    assert merged[0]["product"] == "nginx"
    assert merged[0]["scripts"] == {"a": "1", "b": "2"}
