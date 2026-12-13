"""Tests for lsec.py CLI argument parsing and subcommand dispatch."""

import pytest

import lsec


def test_cli_builds_all_subcommands():
    parser = lsec.build_parser()
    for argv in [
        ["doctor"],
        ["scan", "-f", "targets.txt", "--profile", "quick", "--tcp-only"],
        ["status", "-w", "ws1"],
        ["retrieve", "-w", "ws1", "--jump-host", "jump"],
        ["parse", "-w", "ws1", "--no-probe", "--run-tools", "--tools-file", "tools.yaml"],
        ["enum", "-w", "ws1", "--only", "ssh-audit,nuclei", "--export-cmds", "--tools-file", "tools.yaml"],
        ["auto", "-f", "targets.txt", "-w", "ws1", "--dry-run", "--tools-file", "tools.yaml"],
    ]:
        args = parser.parse_args(argv)
        assert args.command == argv[0]


def test_cli_doctor_dispatch(monkeypatch):
    monkeypatch.setattr(lsec, "run_doctor", lambda: True)
    with pytest.raises(SystemExit) as exc:
        lsec.main(["doctor"])
    assert exc.value.code == 0


def test_cli_default_profile_is_full():
    parser = lsec.build_parser()
    assert parser.parse_args(["scan", "-f", "targets.txt"]).profile == "full"
    assert parser.parse_args(["auto", "-f", "targets.txt"]).profile == "full"
