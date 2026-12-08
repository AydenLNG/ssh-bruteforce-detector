"""
Parser tests. These already pass - the parsers are written.

They are here because parsing is where this kind of tool fails silently. A rule that
is wrong gives you a wrong finding, which is visible. A parser that is wrong gives
you an empty findings list, which looks exactly like a clean log.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from detector import parsers
from detector.events import Outcome, Platform

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class TestAuthLogLines:

    def line(self, text: str):
        return parsers._parse_auth_line(text, 2026)

    def test_failed_password(self):
        e = self.line("Nov 16 09:12:03 ubuntu-vm sshd[1423]: Failed password "
                      "for root from 203.0.113.9 port 48122 ssh2")
        assert e is not None
        assert e.outcome is Outcome.FAILURE
        assert e.username == "root"
        assert e.source_ip == "203.0.113.9"
        assert e.host == "ubuntu-vm"
        assert e.timestamp == datetime(2026, 11, 16, 9, 12, 3)
        assert e.platform is Platform.LINUX

    def test_invalid_user_is_a_distinct_outcome(self):
        """
        Both are failures, but they mean different things: guessing a password
        against a real account, versus guessing which accounts exist.
        """
        e = self.line("Nov 16 09:12:04 ubuntu-vm sshd[1424]: Failed password "
                      "for invalid user admin from 203.0.113.9 port 48123 ssh2")
        assert e.outcome is Outcome.INVALID_USER
        assert e.outcome.is_failed
        assert e.username == "admin"

    def test_accepted_password(self):
        e = self.line("Nov 16 09:13:00 ubuntu-vm sshd[1500]: Accepted password "
                      "for ayden from 192.168.1.10 port 51234 ssh2")
        assert e.outcome is Outcome.SUCCESS
        assert not e.outcome.is_failed

    def test_accepted_publickey(self):
        e = self.line("Nov 16 09:13:00 ubuntu-vm sshd[1500]: Accepted publickey "
                      "for deploy from 192.168.1.22 port 51022 ssh2: RSA SHA256:x")
        assert e is not None
        assert e.outcome is Outcome.SUCCESS
        assert e.username == "deploy"

    def test_usernames_are_lowercased(self):
        """Otherwise Root and root count as two different accounts."""
        e = self.line("Nov 16 09:12:03 ubuntu-vm sshd[1423]: Failed password "
                      "for ROOT from 203.0.113.9 port 48122 ssh2")
        assert e.username == "root"

    def test_raw_line_is_preserved(self):
        text = ("Nov 16 09:12:03 ubuntu-vm sshd[1423]: Failed password "
                "for root from 203.0.113.9 port 48122 ssh2")
        assert self.line(text).raw == text

    def test_non_sshd_lines_are_ignored(self):
        """sudo and CRON live in auth.log and are not SSH authentication."""
        assert self.line("Nov 16 09:05:01 ubuntu-vm sudo: ayden : TTY=pts/0 ; "
                         "USER=root ; COMMAND=/usr/bin/apt update") is None
        assert self.line("Nov 16 09:05:00 ubuntu-vm CRON[9536]: "
                         "pam_unix(cron:session): session opened for user root") is None

    def test_sshd_lines_that_are_not_auth_attempts_are_ignored(self):
        assert self.line("Nov 16 09:12:10 ubuntu-vm sshd[1423]: Received "
                         "disconnect from 192.168.1.10 port 51234:11: "
                         "disconnected by user") is None

    def test_garbage_does_not_raise(self):
        assert self.line("") is None
        assert self.line("not a log line at all") is None
        assert self.line("Nov 99 99:99:99 host sshd[1]: Failed password for a "
                         "from 1.1.1.1") is None


class TestAuthLogFiles:

    def test_clean_log_parses(self):
        r = parsers.parse_auth_log(SAMPLES / "auth_clean.log", assume_year=2026)
        assert len(r.events) > 50
        assert r.skipped > 0, "the clean log contains non-auth noise on purpose"
        assert r.events == sorted(r.events, key=lambda e: e.timestamp)

    def test_bruteforce_log_counts(self):
        r = parsers.parse_auth_log(SAMPLES / "auth_bruteforce.log", assume_year=2026)
        attacker = [e for e in r.events if e.source_ip == "203.0.113.9"]
        assert len([e for e in attacker if e.outcome.is_failed]) == 46
        assert len([e for e in attacker if e.outcome is Outcome.SUCCESS]) == 1

    def test_spray_log_counts(self):
        r = parsers.parse_auth_log(SAMPLES / "auth_spray.log", assume_year=2026)
        attacker = [e for e in r.events if e.source_ip == "198.51.100.7"]
        assert len(attacker) == 28
        assert len({e.username for e in attacker}) == 14

    def test_unparsed_samples_are_reported(self):
        """
        So a parse failure is diagnosable. Without this the CLI can only say
        "0 events", which does not tell you why.
        """
        r = parsers.parse_auth_log(SAMPLES / "auth_clean.log", assume_year=2026)
        assert r.unparsed_samples
        assert len(r.unparsed_samples) <= 5


class TestWindowsCsv:

    def test_parses_and_filters(self):
        r = parsers.parse_windows_csv(SAMPLES / "windows_security.csv")
        assert len(r.events) == 26          # 24 failures + 2 remote successes
        assert all(e.is_remote for e in r.events)
        assert all(e.platform is Platform.WINDOWS for e in r.events)

    def test_console_and_service_logons_are_skipped(self):
        """
        LogonType 2 is someone at the keyboard, 5 is a service starting. Both are
        constant on a normal machine and neither is a remote attack.
        """
        r = parsers.parse_windows_csv(SAMPLES / "windows_security.csv")
        assert "-" not in {e.source_ip for e in r.events}
        # Understood-and-dropped is reported separately from not-understood.
        assert r.filtered == 2          # the LogonType 2 and 5 rows
        assert r.skipped == 1           # the 4672 row

    def test_unknown_event_ids_are_skipped_not_fatal(self):
        """Event 4672 is in the sample specifically to check this."""
        r = parsers.parse_windows_csv(SAMPLES / "windows_security.csv")
        assert r.events, "parser gave up instead of skipping the unknown ID"

    def test_substatus_maps_to_invalid_user(self):
        """0xC0000064 is 'that account does not exist' - Windows' invalid user."""
        r = parsers.parse_windows_csv(SAMPLES / "windows_security.csv")
        assert any(e.outcome is Outcome.INVALID_USER for e in r.events)
        assert any(e.outcome is Outcome.FAILURE for e in r.events)

    def test_4624_is_success(self):
        r = parsers.parse_windows_csv(SAMPLES / "windows_security.csv")
        assert any(e.outcome is Outcome.SUCCESS for e in r.events)


class TestDispatch:

    def test_csv_goes_to_the_windows_parser(self):
        r = parsers.parse(SAMPLES / "windows_security.csv")
        assert all(e.platform is Platform.WINDOWS for e in r.events)

    def test_log_goes_to_the_syslog_parser(self):
        r = parsers.parse(SAMPLES / "auth_bruteforce.log", 2026)
        assert all(e.platform is Platform.LINUX for e in r.events)


class TestTimestampEdgeCases:

    def test_windows_iso_and_space_separated(self):
        assert parsers._parse_win_time("2026-11-16T09:12:03") == \
            datetime(2026, 11, 16, 9, 12, 3)
        assert parsers._parse_win_time("2026-11-16 09:12:03") == \
            datetime(2026, 11, 16, 9, 12, 3)

    def test_windows_fractional_seconds_tolerated(self):
        assert parsers._parse_win_time("2026-11-16 09:12:03.1234567") == \
            datetime(2026, 11, 16, 9, 12, 3)

    def test_unparseable_time_returns_none(self):
        assert parsers._parse_win_time("not a date") is None
        assert parsers._parse_win_time("") is None

    def test_syslog_year_is_assumed_not_invented(self):
        """
        The year is the parser's one genuine blind spot. Changing assume_year must
        change the result, which is what makes the limitation visible rather than
        hidden.
        """
        text = ("Nov 16 09:12:03 h sshd[1]: Failed password for root "
                "from 1.1.1.1 port 2 ssh2")
        assert parsers._parse_auth_line(text, 2025).timestamp.year == 2025
        assert parsers._parse_auth_line(text, 2026).timestamp.year == 2026

    def test_windows_utc_offset_is_dropped(self):
        assert parsers._parse_win_time("2026-11-16T09:12:03+01:00") == \
            datetime(2026, 11, 16, 9, 12, 3)
        assert parsers._parse_win_time("2026-11-16T09:12:03.1234567Z") == \
            datetime(2026, 11, 16, 9, 12, 3)

    def test_windows_dotted_date(self):
        """German and similar locales. The old split('.') destroyed these."""
        assert parsers._parse_win_time("16.11.2026 09:12:03") == \
            datetime(2026, 11, 16, 9, 12, 3)

    def test_year_rollover_keeps_order(self, tmp_path):
        p = tmp_path / "a.log"
        p.write_text(
            "Dec 31 23:59:58 h sshd[1]: Failed password for root from 1.1.1.1 port 2 ssh2\n"
            "Jan  1 00:00:01 h sshd[2]: Failed password for root from 1.1.1.1 port 2 ssh2\n")
        r = parsers.parse_auth_log(p, assume_year=2027)
        assert [e.timestamp for e in r.events] == [
            datetime(2026, 12, 31, 23, 59, 58), datetime(2027, 1, 1, 0, 0, 1)]

    def test_assume_year_is_the_last_entry_year_without_a_wrap(self, tmp_path):
        p = tmp_path / "a.log"
        p.write_text(
            "Nov 16 09:12:03 h sshd[1]: Failed password for root from 1.1.1.1 port 2 ssh2\n")
        assert parsers.parse_auth_log(p, assume_year=2025).events[0].timestamp.year == 2025


# ---------------------------------------------------------------------------
# Real-world line formats and attacker-controlled input
# ---------------------------------------------------------------------------

class TestRealWorldLines:

    def line(self, text: str):
        return parsers._parse_auth_line(text, 2026)

    def test_username_cannot_spoof_the_source_ip(self):
        """
        The username is attacker-chosen and logged verbatim. Logging in as
        "x from 1.2.3.4" must not make 1.2.3.4 the source.
        """
        e = self.line("Nov 16 09:12:03 h sshd[1]: Failed password for invalid user "
                      "x from 1.2.3.4 from 203.0.113.9 port 2 ssh2")
        assert e.source_ip == "203.0.113.9"
        assert e.username == "x from 1.2.3.4"

    def test_spoof_with_fake_port_and_suffix(self):
        e = self.line("Nov 16 09:12:03 h sshd[1]: Failed password for x from 1.2.3.4 "
                      "port 22 ssh2: RSA from 203.0.113.9 port 2 ssh2")
        assert e.source_ip == "203.0.113.9"

    def test_sshd_session_process_name(self):
        """OpenSSH 9.8+ logs authentication from sshd-session."""
        e = self.line("Nov 16 09:12:03 h sshd-session[1]: Failed password for root "
                      "from 203.0.113.9 port 2 ssh2")
        assert e is not None and e.outcome is Outcome.FAILURE

    def test_rfc3339_timestamp(self):
        """rsyslog default on Ubuntu 23.10+. The year comes from the line."""
        e = self.line("2025-03-04T09:12:03.123456+00:00 h sshd[1]: Failed password "
                      "for root from 203.0.113.9 port 2 ssh2")
        assert e is not None
        assert e.timestamp == datetime(2025, 3, 4, 9, 12, 3)

    def test_other_failure_methods(self):
        for method in ("publickey", "keyboard-interactive/pam"):
            e = self.line(f"Nov 16 09:12:03 h sshd[1]: Failed {method} for root "
                          f"from 203.0.113.9 port 2 ssh2: RSA SHA256:x")
            assert e is not None and e.outcome is Outcome.FAILURE, method

    def test_failed_none_is_not_an_attempt(self):
        """Clients probe with 'none' before real auth. Counting it double-counts."""
        assert self.line("Nov 16 09:12:03 h sshd[1]: Failed none for invalid user a "
                         "from 203.0.113.9 port 2 ssh2") is None

    def test_repeated_message_is_counted_n_times(self, tmp_path):
        p = tmp_path / "a.log"
        p.write_text("Nov 16 09:12:03 h sshd[1]: message repeated 5 times: "
                     "[ Failed password for root from 203.0.113.9 port 2 ssh2]\n")
        r = parsers.parse_auth_log(p, assume_year=2026)
        assert len(r.events) == 5
        assert all(e.outcome is Outcome.FAILURE for e in r.events)

    def test_standalone_invalid_user_counts_when_alone(self, tmp_path):
        """Password auth disabled: the 'Invalid user' line is all there is."""
        p = tmp_path / "a.log"
        p.write_text("Nov 16 09:12:03 h sshd[7]: Invalid user oracle "
                     "from 203.0.113.9 port 2\n")
        r = parsers.parse_auth_log(p, assume_year=2026)
        assert len(r.events) == 1
        assert r.events[0].outcome is Outcome.INVALID_USER
        assert r.events[0].username == "oracle"

    def test_standalone_invalid_user_not_double_counted(self, tmp_path):
        p = tmp_path / "a.log"
        p.write_text(
            "Nov 16 09:12:03 h sshd[7]: Invalid user oracle from 203.0.113.9 port 2\n"
            "Nov 16 09:12:05 h sshd[7]: Failed password for invalid user oracle "
            "from 203.0.113.9 port 2 ssh2\n")
        r = parsers.parse_auth_log(p, assume_year=2026)
        assert len(r.events) == 1


class TestWindowsEdgeCases:

    HEADER = "TimeCreated,EventID,Computer,TargetUserName,IpAddress,LogonType,SubStatus\n"

    def test_substatus_is_case_insensitive(self, tmp_path):
        p = tmp_path / "w.csv"
        p.write_text(self.HEADER +
                     "2026-11-16 09:00:00,4625,W,bob,10.0.0.5,3,0XC0000064\n")
        r = parsers.parse_windows_csv(p)
        assert r.events[0].outcome is Outcome.INVALID_USER

    def test_only_local_logons_is_not_a_parse_failure(self, tmp_path):
        """Understood but filtered must be distinguishable from not understood."""
        p = tmp_path / "w.csv"
        p.write_text(self.HEADER + "2026-11-16 09:00:00,4624,W,ayden,-,2,\n")
        r = parsers.parse_windows_csv(p)
        assert r.events == [] and r.filtered == 1 and r.skipped == 0
