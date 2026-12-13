"""Tests for modules.doctor."""

from modules.doctor import check_tools, resolve_tool, run_doctor


def test_resolve_tool(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == "testssl" else None)
    assert resolve_tool(["testssl.sh", "testssl"]) == "/usr/bin/testssl"
    assert resolve_tool("missing_bin") is None


def test_check_tools_and_doctor_required_present(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == "nmap" else None)
    status = check_tools()
    core = {item["label"]: item for item in status["Core"]}
    discovery = {item["label"]: item for item in status["Discovery"]}
    assert core["nmap"]["installed"] is True
    assert core["tmux"]["installed"] is False
    assert "masscan" not in discovery
    assert "naabu" in discovery
    assert run_doctor() is True


def test_run_doctor_missing_required(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert run_doctor() is False
