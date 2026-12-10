"""Concurrent TCP active probes for TLS and unauthenticated HTTP/HTTPS detection."""

import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlparse

from modules.ssh import ssh_exec

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _open_tcp_socket(host, port, timeout=3.0, proxy=None):
    """Open a TCP socket directly or through a SOCKS5 proxy (socks5://host:port)."""
    if not proxy:
        return socket.create_connection((host, int(port)), timeout=timeout)

    parsed = urlparse(proxy if "://" in proxy else f"socks5://{proxy}")
    proxy_host = parsed.hostname
    proxy_port = parsed.port or 1080
    if not proxy_host:
        raise ValueError(f"Invalid proxy URL: {proxy}")

    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        # SOCKS5 greeting: version 5, 1 auth method (0x00 = no auth)
        sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(2)
        if len(resp) < 2 or resp[0] != 5 or resp[1] != 0:
            raise OSError("SOCKS5 proxy rejected no-auth greeting")

        # SOCKS5 CONNECT request using domain name (0x03) so proxy handles IP/hostname
        host_bytes = host.encode("utf-8")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", int(port))
        sock.sendall(req)

        reply = sock.recv(4)
        if len(reply) < 4 or reply[1] != 0:
            raise OSError(f"SOCKS5 CONNECT failed (code={reply[1] if len(reply) > 1 else 'eof'})")

        atyp = reply[3]
        if atyp == 1:
            sock.recv(4 + 2)
        elif atyp == 3:
            alen = sock.recv(1)[0]
            sock.recv(alen + 2)
        elif atyp == 4:
            sock.recv(16 + 2)
        return sock
    except Exception:
        sock.close()
        raise


def _parse_der_cert(der_bytes):
    """Extract CN, SANs, issuer, expiry, and self-signed flag from DER cert via openssl."""
    if not der_bytes or not shutil.which("openssl"):
        return {}
    try:
        r = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"],
            input=der_bytes,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if r.returncode != 0:
            return {}
        text = r.stdout.decode("utf-8", errors="ignore")
    except Exception:
        return {}

    subject = ""
    issuer = ""
    not_after = ""
    sans = []

    for line in text.splitlines():
        s = line.strip()
        if s.startswith("subject="):
            subject = s.split("subject=", 1)[1].strip()
        elif s.startswith("issuer="):
            issuer = s.split("issuer=", 1)[1].strip()
        elif s.startswith("notAfter="):
            not_after = s.split("notAfter=", 1)[1].strip()
        elif "DNS:" in s or "IP Address:" in s:
            for part in s.split(","):
                part = part.strip()
                if part.startswith("DNS:"):
                    sans.append(part[4:].strip())
                elif part.startswith("IP Address:"):
                    sans.append(part[11:].strip())

    cn_match = re.search(r"CN\s*=\s*([^,/]+)", subject)
    cert_cn = cn_match.group(1).strip() if cn_match else ""

    expired = None
    if not_after:
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                dt = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
                expired = dt < datetime.now(timezone.utc)
                break
            except ValueError:
                continue

    return {
        "cert_cn": cert_cn,
        "cert_sans": sans,
        "issuer": issuer,
        "not_after": not_after,
        "expired": expired,
        "self_signed": bool(subject and issuer and subject == issuer),
    }


def probe_tls_local(host, port, sni=None, timeout=3.0, proxy=None):
    """Actively probe a TCP port for TLS locally (or via SOCKS5 proxy)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw_sock = _open_tcp_socket(host, port, timeout=timeout, proxy=proxy)
        try:
            with ctx.wrap_socket(raw_sock, server_hostname=sni or host) as tls:
                cipher_info = tls.cipher()
                info = {
                    "version": tls.version() or "",
                    "cipher": cipher_info[0] if cipher_info else "",
                }
                der = tls.getpeercert(binary_form=True)
                if der:
                    info.update(_parse_der_cert(der))
                return True, info
        finally:
            try:
                raw_sock.close()
            except OSError:
                pass
    except (ssl.SSLError, OSError, TimeoutError):
        return False, {}


def probe_tls_remote(host, port, jump_host, sni=None, timeout=5):
    """Actively probe a TCP port for TLS via an SSH jump host using openssl s_client."""
    server_name = sni or host
    cmd = (
        f"timeout {int(timeout)} bash -c "
        f"'echo | openssl s_client -connect {shlex.quote(f'{host}:{port}')} "
        f"-servername {shlex.quote(server_name)} 2>&1 | head -n 40'"
    )
    stdout, _, _ = ssh_exec(jump_host, cmd, timeout=int(timeout) + 5)
    if not stdout:
        return False, {}
    if "CONNECTED" in stdout and ("BEGIN CERTIFICATE" in stdout or "Protocol" in stdout):
        version = ""
        cipher = ""
        cert_cn = ""
        issuer = ""
        for line in stdout.splitlines():
            s = line.strip()
            if s.startswith("Protocol") and ":" in s:
                version = s.split(":", 1)[1].strip()
            elif s.startswith("Cipher") and ":" in s and not cipher:
                cipher = s.split(":", 1)[1].strip()
            elif s.startswith("subject="):
                m = re.search(r"CN\s*=\s*([^,/]+)", s)
                cert_cn = m.group(1).strip() if m else s.split("subject=", 1)[1].strip()
            elif s.startswith("issuer="):
                issuer = s.split("issuer=", 1)[1].strip()
        return True, {
            "version": version,
            "cipher": cipher,
            "cert_cn": cert_cn,
            "issuer": issuer,
        }
    return False, {}


def _parse_http_response(raw_bytes, scheme, host, port, display_host=None):
    """Parse raw HTTP response bytes into structured web metadata."""
    if not raw_bytes:
        return {"is_web": False}

    text = raw_bytes.decode("utf-8", errors="ignore")
    if not text.startswith("HTTP/"):
        return {"is_web": False}

    header_block, _, body = text.partition("\r\n\r\n")
    if not body and "\n\n" in text:
        header_block, _, body = text.partition("\n\n")

    lines = header_block.splitlines()
    if not lines or not lines[0].startswith("HTTP/"):
        return {"is_web": False}

    parts = lines[0].split()
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None

    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    title = ""
    title_match = TITLE_RE.search(body)
    if title_match:
        title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:120]

    sec_headers = {}
    missing_sec = []
    for h in SECURITY_HEADERS:
        if h in headers:
            sec_headers[h] = headers[h]
        else:
            missing_sec.append(h)

    target_host = display_host or host
    url = f"{scheme}://{target_host}:{port}"

    return {
        "is_web": True,
        "scheme": scheme,
        "url": url,
        "status_code": status_code,
        "title": title,
        "server": headers.get("server", ""),
        "powered_by": headers.get("x-powered-by", ""),
        "redirect": headers.get("location", ""),
        "security_headers": sec_headers,
        "missing_security_headers": missing_sec,
        "body_preview": body[:300],
    }


def _send_http_request(host, port, path="/", use_tls=False, hostname=None, timeout=3.0, proxy=None):
    """Send a single raw HTTP/1.1 GET request and return response bytes."""
    raw_sock = _open_tcp_socket(host, port, timeout=timeout, proxy=proxy)
    sock = raw_sock
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=hostname or host)

        host_hdr = hostname or host
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: lsec\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        sock.sendall(req)

        chunks = []
        total = 0
        while total < 65536:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            except socket.timeout:
                break
        return b"".join(chunks)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_http_local(host, port, use_tls=False, hostname=None, timeout=3.0, proxy=None):
    """Probe a TCP port for HTTP/HTTPS and return parsed web metadata."""
    scheme = "https" if use_tls else "http"
    try:
        raw = _send_http_request(
            host, port, path="/", use_tls=use_tls, hostname=hostname, timeout=timeout, proxy=proxy
        )
        parsed = _parse_http_response(raw, scheme, host, port, display_host=hostname)
        # If plain HTTP gets a 400 indicating HTTPS is required, retry with TLS
        if (
            not use_tls
            and parsed.get("is_web")
            and parsed.get("status_code") == 400
            and "https" in parsed.get("body_preview", "").lower()
        ):
            raw_tls = _send_http_request(
                host, port, path="/", use_tls=True, hostname=hostname, timeout=timeout, proxy=proxy
            )
            parsed_tls = _parse_http_response(raw_tls, "https", host, port, display_host=hostname)
            if parsed_tls.get("is_web"):
                parsed_tls.pop("body_preview", None)
                return parsed_tls
        parsed.pop("body_preview", None)
        return parsed
    except (ssl.SSLError, OSError, TimeoutError):
        return {"is_web": False}


def probe_http_remote(host, port, use_tls=False, hostname=None, jump_host=None, timeout=5):
    """Probe a TCP port for HTTP/HTTPS via an SSH jump host using curl."""
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}:{port}/"
    host_hdr = f"-H {shlex.quote('Host: ' + hostname)}" if hostname else ""
    cmd = f"curl -skD - -m {int(timeout)} {host_hdr} {shlex.quote(url)} 2>/dev/null | head -c 65536"
    stdout, _, rc = ssh_exec(jump_host, cmd, timeout=int(timeout) + 5)
    if rc != 0 or not stdout:
        return {"is_web": False}
    parsed = _parse_http_response(stdout.encode("utf-8", errors="ignore"), scheme, host, port, display_host=hostname)
    parsed.pop("body_preview", None)
    return parsed


def probe_web_files(host, port, use_tls=False, hostname=None, timeout=3.0, proxy=None):
    """Unauthenticated check for common exposed files and security headers."""
    paths = ["/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.env", "/server-status"]
    scheme = "https" if use_tls else "http"
    results = {
        "target": f"{scheme}://{hostname or host}:{port}",
        "paths": {},
    }
    for path in paths:
        try:
            raw = _send_http_request(
                host, port, path=path, use_tls=use_tls, hostname=hostname, timeout=timeout, proxy=proxy
            )
            parsed = _parse_http_response(raw, scheme, host, port, display_host=hostname)
            if parsed.get("is_web"):
                results["paths"][path] = {
                    "status_code": parsed.get("status_code"),
                    "redirect": parsed.get("redirect", ""),
                    "preview": parsed.get("body_preview", "")[:200],
                }
        except (ssl.SSLError, OSError, TimeoutError):
            continue
    return results


def _probe_single_tls(svc, jump_host=None, proxy=None, timeout=3.0):
    host = svc["host"]
    port = svc["port"]
    sni = svc.get("hostname") or None
    if jump_host:
        is_tls, info = probe_tls_remote(host, port, jump_host, sni=sni, timeout=max(5, int(timeout)))
    else:
        is_tls, info = probe_tls_local(host, port, sni=sni, timeout=timeout, proxy=proxy)
    if is_tls:
        svc["tls"] = True
        svc["tls_detected_by"] = "active_probe"
        svc["tls_info"] = info
    return svc


def _probe_single_http(svc, jump_host=None, proxy=None, timeout=3.0):
    host = svc["host"]
    port = svc["port"]
    hostname = svc.get("hostname") or None
    use_tls = bool(svc.get("tls"))
    if jump_host:
        web = probe_http_remote(host, port, use_tls=use_tls, hostname=hostname, jump_host=jump_host, timeout=max(5, int(timeout)))
    else:
        web = probe_http_local(host, port, use_tls=use_tls, hostname=hostname, timeout=timeout, proxy=proxy)
    if web.get("is_web"):
        svc["is_web"] = True
        svc["web_info"] = web
        if web.get("scheme") == "https" and not svc.get("tls"):
            svc["tls"] = True
            svc["tls_detected_by"] = "http_redirect_tls"
    else:
        svc.setdefault("is_web", False)
        svc.setdefault("web_info", {})
    return svc


def probe_services(services, jump_host=None, proxy=None, timeout=3.0, workers=50):
    """Concurrently probe all open TCP services for TLS and unauthenticated HTTP/HTTPS."""
    tcp_services = [s for s in services if s.get("protocol") == "tcp"]
    if not tcp_services:
        return services

    # Stage 1: TLS probe on all TCP services
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(_probe_single_tls, svc, jump_host, proxy, timeout)
            for svc in tcp_services
        ]
        for fut in as_completed(futures):
            fut.result()

    # Stage 2: HTTP/HTTPS probe on all TCP services
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(_probe_single_http, svc, jump_host, proxy, timeout)
            for svc in tcp_services
        ]
        for fut in as_completed(futures):
            fut.result()

    return services
