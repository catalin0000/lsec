"""Target parsing, normalization, exclusions, and DNS resolution."""

import ipaddress
import json
import os
import re
import socket
from urllib.parse import urlparse

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def normalize_target(raw):
    """Normalize a target line (IP, CIDR, hostname, or URL). Returns None if blank/comment/invalid."""
    if not raw:
        return None
    line = raw.strip()
    if not line or line.startswith("#"):
        return None

    # Strip inline comments
    if " #" in line:
        line = line.split(" #", 1)[0].strip()

    # Extract host from URLs like https://example.com:8443/path
    if "://" in line:
        parsed = urlparse(line)
        line = parsed.hostname or ""
        if not line:
            return None

    # Strip trailing dot on FQDNs
    candidate = line.rstrip(".")

    # Check IP address
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass

    # Check CIDR network
    if "/" in candidate:
        try:
            return str(ipaddress.ip_network(candidate, strict=False))
        except ValueError:
            return None

    # Check hostname
    if HOSTNAME_RE.match(candidate):
        return candidate.lower()

    return None


def _parse_exclude_items(exclude=None, exclude_file=None):
    """Collect normalized exclusion entries from comma-separated string/list and/or file."""
    raw_items = []
    if isinstance(exclude, str):
        raw_items.extend(exclude.split(","))
    elif isinstance(exclude, (list, tuple, set)):
        for item in exclude:
            raw_items.extend(str(item).split(","))

    if exclude_file:
        if not os.path.isfile(exclude_file):
            raise FileNotFoundError(f"Exclude file not found: {exclude_file}")
        with open(exclude_file, "r", encoding="utf-8") as f:
            raw_items.extend(f.readlines())

    excludes = []
    seen = set()
    for raw in raw_items:
        norm = normalize_target(raw)
        if norm and norm not in seen:
            seen.add(norm)
            excludes.append(norm)
    return excludes


def _is_excluded(target, exclude_set, exclude_networks):
    """Return True if target matches an excluded entry or falls inside an excluded CIDR."""
    if target in exclude_set:
        return True
    try:
        ip = ipaddress.ip_address(target)
        return any(ip in net for net in exclude_networks)
    except ValueError:
        return False


def load_targets(targets_file, exclude=None, exclude_file=None):
    """Load, normalize, deduplicate, and filter targets. Returns (targets, excludes)."""
    if not os.path.isfile(targets_file):
        raise FileNotFoundError(f"Targets file not found: {targets_file}")

    excludes = _parse_exclude_items(exclude=exclude, exclude_file=exclude_file)
    exclude_set = set(excludes)
    exclude_networks = []
    for ex in excludes:
        if "/" in ex:
            try:
                exclude_networks.append(ipaddress.ip_network(ex, strict=False))
            except ValueError:
                pass

    targets = []
    seen = set()
    with open(targets_file, "r", encoding="utf-8") as f:
        for line in f:
            norm = normalize_target(line)
            if not norm or norm in seen:
                continue
            if _is_excluded(norm, exclude_set, exclude_networks):
                continue
            seen.add(norm)
            targets.append(norm)

    if not targets:
        raise ValueError(f"No valid targets found in {targets_file}")

    return targets, excludes


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_targets(targets, reverse_dns=True):
    """Resolve hostnames to IPs and optionally reverse-DNS IPs. Returns IP<->hostname maps."""
    ip_to_hostnames = {}
    hostname_to_ips = {}

    for target in targets:
        if "/" in target:
            continue
        if _is_ip(target):
            if reverse_dns:
                try:
                    rdns, _, _ = socket.gethostbyaddr(target)
                    rdns = rdns.rstrip(".").lower()
                    if rdns:
                        ip_to_hostnames.setdefault(target, [])
                        if rdns not in ip_to_hostnames[target]:
                            ip_to_hostnames[target].append(rdns)
                except (socket.herror, socket.gaierror, OSError):
                    pass
        else:
            try:
                infos = socket.getaddrinfo(target, None, socket.AF_INET)
                ips = sorted({info[4][0] for info in infos})
                if ips:
                    hostname_to_ips[target] = ips
                    for ip in ips:
                        ip_to_hostnames.setdefault(ip, [])
                        if target not in ip_to_hostnames[ip]:
                            ip_to_hostnames[ip].append(target)
            except (socket.gaierror, OSError):
                pass

    return {
        "ip_to_hostnames": ip_to_hostnames,
        "hostname_to_ips": hostname_to_ips,
    }


def save_hosts_map(path, hosts_map):
    """Save IP<->hostname map to JSON."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hosts_map, f, indent=2)


def load_hosts_map(path):
    """Load IP<->hostname map from JSON if present."""
    if not path or not os.path.isfile(path):
        return {"ip_to_hostnames": {}, "hostname_to_ips": {}}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            data.setdefault("ip_to_hostnames", {})
            data.setdefault("hostname_to_ips", {})
            return data
    except (json.JSONDecodeError, OSError):
        pass
    return {"ip_to_hostnames": {}, "hostname_to_ips": {}}
