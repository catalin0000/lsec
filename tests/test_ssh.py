"""Tests for modules.ssh."""

import subprocess
from unittest.mock import MagicMock

from modules.ssh import ssh_exec, sync_from_remote, sync_to_remote


def test_ssh_exec_success(monkeypatch):
    mock_run = MagicMock(return_value=subprocess.CompletedProcess(["ssh"], 0, "ok\n", ""))
    monkeypatch.setattr(subprocess, "run", mock_run)
    out, err, rc = ssh_exec("jump", "echo ok", timeout=10)
    assert out == "ok\n"
    assert err == ""
    assert rc == 0


def test_ssh_exec_timeout(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run", MagicMock(side_effect=subprocess.TimeoutExpired("ssh", 5))
    )
    out, err, rc = ssh_exec("jump", "sleep 10", timeout=5)
    assert rc == -1
    assert "timed out" in err


def test_sync_to_remote_prefers_rsync(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/rsync" if name == "rsync" else None)
    mock_run = MagicMock(return_value=subprocess.CompletedProcess(["rsync"], 0, "", ""))
    monkeypatch.setattr(subprocess, "run", mock_run)

    assert sync_to_remote("jump", "/tmp/a", "/tmp/b", timeout=120) is True
    called_cmd = mock_run.call_args[0][0]
    assert called_cmd[0] == "rsync"
    assert mock_run.call_args[1]["timeout"] == 120


def test_sync_from_remote_falls_back_to_scp(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    mock_run = MagicMock(return_value=subprocess.CompletedProcess(["scp"], 0, "", ""))
    monkeypatch.setattr(subprocess, "run", mock_run)

    assert sync_from_remote("jump", "/remote/out/", "/local/out/", timeout=250) is True
    called_cmd = mock_run.call_args[0][0]
    assert called_cmd[0] == "scp"
    assert mock_run.call_args[1]["timeout"] == 250
