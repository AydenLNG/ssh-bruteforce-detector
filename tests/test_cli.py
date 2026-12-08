"""
CLI tests: exit codes are the contract for anything that automates this tool.
"""

from __future__ import annotations

from pathlib import Path

import detect

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_exit_codes_on_samples():
    assert detect.main([str(SAMPLES / "auth_clean.log"), "--year", "2026"]) == 0
    assert detect.main([str(SAMPLES / "auth_spray.log"), "--year", "2026"]) == 1
    assert detect.main([str(SAMPLES / "auth_bruteforce.log"), "--year", "2026"]) == 2


def test_directory_is_a_clean_error_not_a_traceback(capsys):
    assert detect.main([str(SAMPLES)]) == 3
    assert "not a file" in capsys.readouterr().err


def test_missing_file(tmp_path):
    assert detect.main([str(tmp_path / "nope.log")]) == 3


def test_only_local_logons_is_clean_not_a_parse_failure(tmp_path):
    p = tmp_path / "w.csv"
    p.write_text("TimeCreated,EventID,TargetUserName,IpAddress,LogonType,SubStatus\n"
                 "2026-11-16 09:00:00,4624,ayden,-,2,\n")
    assert detect.main([str(p)]) == 0


def test_unrecognised_file_is_a_parse_failure(tmp_path):
    p = tmp_path / "x.log"
    p.write_text("hello\nworld\n")
    assert detect.main([str(p)]) == 3
