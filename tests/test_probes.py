"""Tests for modules.probes."""

import subprocess
from unittest.mock import MagicMock

from modules.probes import (
    _open_tcp_socket,
    _parse_der_cert,
    _parse_http_response,
    probe_http_local,
    probe_http_remote,
    probe_services,
    probe_tls_remote,
    probe_web_files,
)


def test_parse_http_response_extracts_metadata_and_headers():
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.24\r\n"
        b"X-Powered-By: PHP/8.2\r\n"
        b"Strict-Transport-Security: max-age=31536000\r\n"
        b"\r\n"
        b"<html><head><title>  Admin   Portal </title></head><body>hi</body></html>"
    )
    res = _parse_http_response(raw, "https", "10.0.0.1", 8443, display_host="app.local")
    assert res["is_web"] is True
    assert res["status_code"] == 200
    assert res["title"] == "Admin Portal"
    assert res["server"] == "nginx/1.24"
    assert res["powered_by"] == "PHP/8.2"
    assert res["url"] == "https://app.local:8443"
    assert "strict-transport-security" in res["security_headers"]
    assert "content-security-policy" in res["missing_security_headers"]


def test_probe_http_local_retries_tls_on_400(monkeypatch):
    calls = []

    def fake_send(host, port, path="/", use_tls=False, hostname=None, timeout=3.0, proxy=None):
        calls.append(use_tls)
        if not use_tls:
            return b"HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port"
        return b"HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n<title>Secure</title>"

    monkeypatch.setattr("modules.probes._send_http_request", fake_send)
    res = probe_http_local("10.0.0.1", 8443, use_tls=False)
    assert calls == [False, True]
    assert res["is_web"] is True
    assert res["scheme"] == "https"
    assert res["title"] == "Secure"


def test_probe_tls_and_http_remote(monkeypatch):
    def fake_ssh(host, cmd, timeout=10):
        if "openssl s_client" in cmd:
            return (
                "CONNECTED(00000003)\n"
                "subject=CN = dc01.corp.local\n"
                "issuer=CN = Corp CA\n"
                "Protocol  : TLSv1.3\n"
                "Cipher    : TLS_AES_256_GCM_SHA384\n"
                "-----BEGIN CERTIFICATE-----\n",
                "",
                0,
            )
        return ("HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n", "", 0)

    monkeypatch.setattr("modules.probes.ssh_exec", fake_ssh)
    is_tls, info = probe_tls_remote("10.0.0.10", 443, "jumpbox")
    assert is_tls is True
    assert info["version"] == "TLSv1.3"
    assert info["cert_cn"] == "dc01.corp.local"

    web = probe_http_remote("10.0.0.10", 443, use_tls=True, jump_host="jumpbox")
    assert web["is_web"] is True
    assert web["status_code"] == 302
    assert web["redirect"] == "/login"


def test_parse_der_cert_mocked(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/openssl")
    stdout = (
        b"subject=CN = test.local\n"
        b"issuer=CN = test.local\n"
        b"notAfter=Jan  1 00:00:00 2020 GMT\n"
        b"X509v3 Subject Alternative Name:\n"
        b"    DNS:test.local, IP Address:10.0.0.1\n"
    )
    monkeypatch.setattr(
        subprocess, "run", MagicMock(return_value=subprocess.CompletedProcess(["openssl"], 0, stdout, b""))
    )
    info = _parse_der_cert(b"fake-der")
    assert info["cert_cn"] == "test.local"
    assert info["self_signed"] is True
    assert info["expired"] is True
    assert "10.0.0.1" in info["cert_sans"]


def test_socks5_handshake_mocked(monkeypatch):
    fake_sock = MagicMock()
    fake_sock.recv.side_effect = [b"\x05\x00", b"\x05\x00\x00\x01", b"\x00\x00\x00\x00\x00\x00"]
    monkeypatch.setattr("socket.create_connection", lambda addr, timeout=3.0: fake_sock)
    sock = _open_tcp_socket("10.0.0.1", 80, proxy="socks5://127.0.0.1:1080")
    assert sock is fake_sock
    assert fake_sock.sendall.call_count == 2


def test_probe_services_skips_udp(monkeypatch):
    probed_ports = []

    def fake_tls(host, port, sni=None, timeout=3.0, proxy=None):
        probed_ports.append(("tls", port))
        return (port == 443, {"version": "TLSv1.3"} if port == 443 else {})

    def fake_http(host, port, use_tls=False, hostname=None, timeout=3.0, proxy=None):
        probed_ports.append(("http", port))
        return {"is_web": port == 443, "scheme": "https", "url": f"https://{host}:{port}"}

    monkeypatch.setattr("modules.probes.probe_tls_local", fake_tls)
    monkeypatch.setattr("modules.probes.probe_http_local", fake_http)

    services = [
        {"host": "10.0.0.1", "port": 443, "protocol": "tcp", "tls": False},
        {"host": "10.0.0.1", "port": 161, "protocol": "udp", "tls": False},
    ]
    probe_services(services, workers=2)
    assert ("tls", 443) in probed_ports
    assert ("http", 443) in probed_ports
    assert all(p != 161 for _, p in probed_ports)
    assert services[0]["tls"] is True
    assert services[0]["is_web"] is True


def test_probe_web_files(monkeypatch):
    def fake_send(host, port, path="/", use_tls=False, hostname=None, timeout=3.0, proxy=None):
        if path == "/robots.txt":
            return b"HTTP/1.1 200 OK\r\n\r\nUser-agent: *\nDisallow: /admin"
        return b"HTTP/1.1 404 Not Found\r\n\r\nNot Found"

    monkeypatch.setattr("modules.probes._send_http_request", fake_send)
    res = probe_web_files("10.0.0.1", 80)
    assert res["paths"]["/robots.txt"]["status_code"] == 200
    assert res["paths"]["/.env"]["status_code"] == 404
