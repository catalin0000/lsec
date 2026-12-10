"""Tests for modules.auto."""

from modules.auto import run_auto


def test_run_auto_local_pipeline(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr("modules.auto.run_scan", lambda **kw: called.append(("scan", kw["wait"])))
    monkeypatch.setattr("modules.auto.parse_nmap", lambda **kw: called.append(("parse", kw["probe"])) or {"host_count": 1})
    monkeypatch.setattr("modules.auto.run_enum", lambda **kw: called.append(("enum", kw["workers"])) or {"completed": 2})

    res = run_auto("targets.txt", workspace_dir=str(tmp_path), parallel=2, enum_workers=2)
    assert called == [("scan", True), ("parse", True), ("enum", 2)]
    assert res["enum"]["completed"] == 2


def test_run_auto_remote_waits_and_retrieves(tmp_path, monkeypatch):
    called = []
    status_seq = iter([{"running": True}, {"running": False}])

    monkeypatch.setattr("modules.auto.run_scan", lambda **kw: called.append(("scan", kw["jump_host"])))
    monkeypatch.setattr("modules.auto.check_status", lambda ws: next(status_seq))
    monkeypatch.setattr("modules.auto.time.sleep", lambda s: None)
    monkeypatch.setattr("modules.auto.retrieve_scan", lambda **kw: called.append(("retrieve", kw["jump_host"])) or True)
    monkeypatch.setattr("modules.auto.parse_nmap", lambda **kw: called.append(("parse", kw["jump_host"])) or {})
    monkeypatch.setattr("modules.auto.run_enum", lambda **kw: called.append(("enum", kw["jump_host"])) or {})

    run_auto("targets.txt", workspace_dir=str(tmp_path), jump_host="jumpbox", poll_interval=0)
    assert called == [
        ("scan", "jumpbox"),
        ("retrieve", "jumpbox"),
        ("parse", "jumpbox"),
        ("enum", "jumpbox"),
    ]


def test_run_auto_keyboard_interrupt_handled(tmp_path, monkeypatch):
    monkeypatch.setattr("modules.auto.run_scan", lambda **kw: (_ for _ in ()).throw(KeyboardInterrupt()))
    res = run_auto("targets.txt", workspace_dir=str(tmp_path))
    assert res == {"interrupted": True}
