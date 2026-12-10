"""Tests for lsec.py CLI argument parsing and subcommand dispatch."""

import pytest

import lsec


def test_cli_builds_all_subcommands():
    parser = lsec.build_parser()
    for argv in [
        ["doctor"],
        ["scan", "-f", "targets.txt", "--profile", "quick", "--two-stage", "--tcp-only"],
        ["status", "-w", "ws1"],
        ["retrieve", "-w", "ws1", "--jump-host", "jump"],
        ["parse", "-w", "ws1", "--no-probe"],
        ["enum", "-w", "ws1", "--only", "ssh-audit,nuclei", "--export-cmds"],
        ["auto", "-f", "targets.txt", "-w", "ws1", "--dry-run"],
    ]:
        args = parser.parse_args(argv)
        assert args.command == argv[0]


def test_cli_doctor_dispatch(monkeypatch):
    monkeypatch.setattr(lsec, "run_doctor", lambda: True)
    with pytest.raises(SystemExit) as exc:
        lsec.main(["doctor"])
    assert exc.value.code == 0
