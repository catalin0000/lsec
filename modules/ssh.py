"""SSH execution and remote file synchronization helpers."""

import shutil
import subprocess


def ssh_exec(host, command, timeout=60):
    """Run a command on a remote host via SSH. Returns (stdout, stderr, returncode)."""
    try:
        r = subprocess.run(
            ["ssh", host, command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        return "", "SSH command timed out", -1
    except FileNotFoundError:
        return "", "ssh not found", -1
    except Exception as e:
        return "", str(e), -1


def sync_to_remote(host, local, remote, timeout=300):
    """Upload a local file or directory to a remote host (rsync preferred, scp fallback)."""
    if shutil.which("rsync"):
        cmd = ["rsync", "-az", local, f"{host}:{remote}"]
    else:
        cmd = ["scp", "-r", local, f"{host}:{remote}"]

    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0
    except Exception as e:
        print(f"  Transfer error: {e}")
        return False


def sync_from_remote(host, remote, local, timeout=300):
    """Download a remote file or directory to local path (rsync preferred, scp fallback)."""
    if shutil.which("rsync"):
        cmd = ["rsync", "-az", f"{host}:{remote}", local]
    else:
        cmd = ["scp", "-r", f"{host}:{remote}", local]

    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0
    except Exception as e:
        print(f"  Transfer error: {e}")
        return False


def scp_to_remote(host, local, remote, timeout=300):
    """Backwards-compatible alias for sync_to_remote."""
    return sync_to_remote(host, local, remote, timeout=timeout)


def scp_from_remote(host, remote, local, timeout=300):
    """Backwards-compatible alias for sync_from_remote."""
    return sync_from_remote(host, remote, local, timeout=timeout)
