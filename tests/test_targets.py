"""Tests for modules.targets."""

import socket

import pytest

from modules.targets import load_targets, normalize_target, resolve_targets


def test_normalize_target():
    assert normalize_target("  10.0.0.1  ") == "10.0.0.1"
    assert normalize_target("10.0.0.5/24") == "10.0.0.0/24"
    assert normalize_target("https://Example.COM:8443/login") == "example.com"
    assert normalize_target("# comment") is None
    assert normalize_target("") is None
    assert normalize_target("not a valid target!!!") is None


def test_load_targets_with_excludes(tmp_path):
    tfile = tmp_path / "targets.txt"
    tfile.write_text(
        "# scope\n10.0.0.1\n10.0.0.2\n10.0.1.5\nhttps://app.corp.local/test\n10.0.0.1\n",
        encoding="utf-8",
    )
    efile = tmp_path / "exclude.txt"
    efile.write_text("10.0.1.0/24\n", encoding="utf-8")

    targets, excludes = load_targets(str(tfile), exclude="10.0.0.2", exclude_file=str(efile))
    assert targets == ["10.0.0.1", "app.corp.local"]
    assert "10.0.0.2" in excludes
    assert "10.0.1.0/24" in excludes


def test_load_targets_empty_raises(tmp_path):
    tfile = tmp_path / "empty.txt"
    tfile.write_text("# only comments\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_targets(str(tfile))


def test_resolve_targets_mocked(monkeypatch):
    def fake_getaddrinfo(host, port, family):
        if host == "web.corp.local":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.20", 0))]
        raise socket.gaierror("not found")

    def fake_gethostbyaddr(ip):
        if ip == "10.0.0.10":
            return ("dc01.corp.local", [], ["10.0.0.10"])
        raise socket.herror("no ptr")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyaddr", fake_gethostbyaddr)

    hmap = resolve_targets(["10.0.0.10", "web.corp.local", "10.0.0.0/24"])
    assert hmap["hostname_to_ips"]["web.corp.local"] == ["10.0.0.20"]
    assert "web.corp.local" in hmap["ip_to_hostnames"]["10.0.0.20"]
    assert "dc01.corp.local" in hmap["ip_to_hostnames"]["10.0.0.10"]
