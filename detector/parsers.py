"""
Parsers: raw log text in, Event objects out. The only code that knows about
platforms.

WHAT MAKES LOG PARSING HARD, which is worth understanding before reading the regexes:

1. Classic syslog has no year. The timestamp is "Nov 16 09:12:03" and that is all
   you get. We take `assume_year` as the year of the LAST entry in the file and
   step back a year each time the month wraps from late in the year to early (Dec
   to Jan), so a log spanning New Year stays in order. Newer systems (rsyslog on
   Ubuntu 23.10+) write RFC 3339 timestamps that carry the year, and those are
   used as-is.

2. There are several different failure lines for the same event. sshd logs "Failed
   password for invalid user admin" AND a separate "Invalid user admin" line for the
   same attempt. If you match both you double-count, and your thresholds are
   silently twice as sensitive as you think. But when password authentication is
   disabled, a scanner probing usernames leaves ONLY the "Invalid user" line. So a
   standalone "Invalid user" line counts as an attempt only when the same sshd
   process (host + pid) logged no "Failed ..." line of its own.

3. The username is attacker-controlled text. A client can log in as
   "x from 1.2.3.4" and sshd writes that into the line verbatim, followed by the
   real "from <ip> port <n>". So the patterns are anchored at the END of the line
   and take the LAST "from <ip> port <n>", which is the one sshd wrote.

4. rsyslog collapses identical consecutive lines into "message repeated N times:
   [ ... ]". sshd retrying within one connection produces exactly that, so the
   wrapper is unpacked and the attempt counted N times.

5. Not every line is an authentication attempt. sudo, CRON, systemd-logind and
   session-opened messages all live in auth.log. Anything we do not recognise is
   skipped and counted, and the count is reported. A parser that silently drops 90%
   of a file looks identical to one that works.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path

from detector.events import Event, Outcome, Platform

# ---------------------------------------------------------------------------
# Linux / OpenSSH
# ---------------------------------------------------------------------------

# Nov 16 09:12:03 ubuntu-vm sshd[1423]: Failed password for root from 203.0.113.9 port 48122 ssh2
# 2026-11-16T09:12:03.123456+00:00 ubuntu-vm sshd-session[1423]: Failed password ...
_SYSLOG = re.compile(
    r"^(?:"
    r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|"
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r")\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[\w.-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

# OpenSSH 9.8 split the per-connection work into sshd-session, and 10.0 added
# sshd-auth. All three write the authentication lines we care about.
_SSHD_PROCS = {"sshd", "sshd-session", "sshd-auth"}

_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<inner>.*?)\s*\]$")

# Everything after the username: the LAST "from <ip> port <n>" on the line, then
# whatever sshd appends (" ssh2", ": RSA SHA256:..."). The username group is greedy
# so that an injected "from" inside the username cannot win.
_TAIL = r" from (?P<ip>\S+) port \d+(?: ssh2)?(?::.*)?$"

# Methods that represent a guess. "none" is deliberately absent: clients send it
# as a probe before real authentication, and counting it would double-count.
_FAIL_METHODS = r"(?:password|publickey|keyboard-interactive/pam|keyboard-interactive|hostbased)"
_OK_METHODS = (r"(?:password|publickey|keyboard-interactive/pam|keyboard-interactive|"
               r"hostbased|gssapi-with-mic)")

# Order matters: "invalid user" must be tried before the plain variant, because the
# plain pattern would also match it and report the wrong outcome.
_MESSAGES: list[tuple[re.Pattern, Outcome]] = [
    (re.compile(rf"^Failed {_FAIL_METHODS} for invalid user (?P<user>.*){_TAIL}"),
     Outcome.INVALID_USER),
    (re.compile(rf"^Failed {_FAIL_METHODS} for (?P<user>.*){_TAIL}"),
     Outcome.FAILURE),
    (re.compile(rf"^Accepted {_OK_METHODS} for (?P<user>.*){_TAIL}"),
     Outcome.SUCCESS),
]

# Standalone "Invalid user X from IP port N". Only counted when the same sshd
# process logged no "Failed ..." line - see point 2 in the module docstring.
_INVALID_USER = re.compile(rf"^Invalid user (?P<user>.*){_TAIL}")

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


@dataclass
class ParseResult:
    """
    Events plus what was skipped.

    The skipped count exists so that a parser failure is visible. If you point this
    at a log format it does not understand, `events` is empty and `skipped` equals
    the line count, and the CLI says so loudly instead of reporting "no findings",
    which is what a clean log also reports. Those two cases must never look the same.

    `filtered` is different from `skipped`: those records WERE understood, as
    authentication events that are not remote (Windows console and service
    logons), and were dropped on purpose.
    """

    events: list[Event]
    skipped: int = 0
    unparsed_samples: list[str] = field(default_factory=list)
    filtered: int = 0


@dataclass
class _AuthRecord:
    """One recognised sshd line, before year correction and deduplication."""

    event: Event
    count: int                 # >1 when unpacked from "message repeated N times"
    key: tuple[str, str]       # (host, pid) - identifies the sshd process
    standalone_invalid: bool   # a bare "Invalid user" line
    has_year: bool             # RFC 3339 timestamp, so no year guessing needed


def parse_auth_log(path: str | Path, assume_year: int | None = None) -> ParseResult:
    """
    Parse a Linux auth.log.

    `assume_year` is the year of the most recent entry in the file. Earlier entries
    step back one year for each Dec -> Jan wrap. When omitted, the current year is
    used, and moved back one if that would put the last entry in the future.
    """
    records: list[_AuthRecord] = []
    skipped = 0
    samples: list[str] = []

    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            rec = _parse_auth_record(line, 2000)   # placeholder leap year, fixed below
            if rec is None:
                skipped += 1
                if len(samples) < 5:
                    samples.append(line)
            else:
                records.append(rec)

    _fix_years(records, assume_year)

    # Drop standalone "Invalid user" lines whose sshd process also logged a
    # "Failed ..." line, which already counts the same attempt.
    failed_keys = {r.key for r in records
                   if r.event.outcome.is_failed and not r.standalone_invalid}
    events: list[Event] = []
    for r in records:
        if r.standalone_invalid and r.key in failed_keys:
            continue
        events.extend([r.event] * r.count)

    events.sort(key=lambda e: e.timestamp)    # stable: file order kept on ties
    return ParseResult(events, skipped, samples)


def _fix_years(records: list[_AuthRecord], assume_year: int | None) -> None:
    """Replace the placeholder year on yearless records, in place."""
    yearless = [r for r in records if not r.has_year]
    if not yearless:
        return

    # Count Dec -> Jan style wraps. A drop of 6+ months is a new year; a smaller
    # drop is just slightly out-of-order lines around a month boundary.
    wraps_before: list[int] = []
    wraps, prev = 0, None
    for r in yearless:
        month = r.event.timestamp.month
        if prev is not None and prev - month >= 6:
            wraps += 1
        wraps_before.append(wraps)
        prev = month

    last_year = assume_year or datetime.now().year
    if assume_year is None:
        last = yearless[-1].event.timestamp
        if _with_year(last, last_year) > datetime.now() + timedelta(days=1):
            last_year -= 1

    for r, w in zip(yearless, wraps_before):
        r.event = replace(r.event,
                          timestamp=_with_year(r.event.timestamp, last_year - (wraps - w)))


def _with_year(ts: datetime, year: int) -> datetime:
    """ts with its year changed. Feb 29 in a non-leap year becomes Feb 28."""
    try:
        return ts.replace(year=year)
    except ValueError:
        return ts.replace(year=year, day=28)


def _parse_auth_line(line: str, year: int) -> Event | None:
    """One line to one Event, or None if it is not an authentication attempt."""
    rec = _parse_auth_record(line, year)
    return rec.event if rec else None


def _parse_auth_record(line: str, year: int) -> _AuthRecord | None:
    m = _SYSLOG.match(line)
    if not m:
        return None
    if m.group("proc") not in _SSHD_PROCS:
        return None            # sudo, CRON, systemd - not our concern

    message = m.group("message")
    count = 1
    rep = _REPEATED.match(message)
    if rep:
        count = int(rep.group("n"))
        message = rep.group("inner")

    standalone_invalid = False
    for pattern, outcome in _MESSAGES:
        mm = pattern.match(message)
        if mm:
            break
    else:
        mm = _INVALID_USER.match(message)
        if not mm:
            return None
        outcome = Outcome.INVALID_USER
        standalone_invalid = True

    try:
        if m.group("iso"):
            ts = datetime.strptime(m.group("iso"), "%Y-%m-%dT%H:%M:%S")
        else:
            ts = datetime.strptime(
                f"{year}-{_MONTHS[m.group('month')]:02d}-{int(m.group('day')):02d} "
                f"{m.group('time')}",
                "%Y-%m-%d %H:%M:%S",
            )
    except (KeyError, ValueError):
        return None

    event = Event(
        timestamp=ts,
        source_ip=mm.group("ip"),
        username=mm.group("user").lower() or None,
        outcome=outcome,
        platform=Platform.LINUX,
        host=m.group("host"),
        raw=line,
    )
    return _AuthRecord(event=event, count=count,
                       key=(m.group("host"), m.group("pid") or ""),
                       standalone_invalid=standalone_invalid,
                       has_year=bool(m.group("iso")))


# ---------------------------------------------------------------------------
# Windows Security log
# ---------------------------------------------------------------------------

# 4624 = successful logon, 4625 = failed logon. These two IDs are the whole of
# Windows authentication monitoring for our purposes.
WIN_SUCCESS = "4624"
WIN_FAILURE = "4625"

# LogonType 3 is network, 10 is RemoteInteractive (RDP). 2 is the physical console
# and 5 is a service starting - neither is a remote attack, and both appear
# constantly on a normal machine. Including them would flood the output.
REMOTE_LOGON_TYPES = {"3", "10"}

# 4625 carries a SubStatus explaining WHY it failed. 0xC0000064 is "user does not
# exist", which is the Windows equivalent of sshd's "invalid user" and is how we
# tell username enumeration from password guessing on this platform.
SUBSTATUS_NO_SUCH_USER = {"0xc0000064", "3221225572"}   # compared lowercased


def parse_windows_csv(path: str | Path) -> ParseResult:
    """
    Parse a Security log exported to CSV.

    WHY CSV AND NOT .evtx. Reading the native binary event log needs either a
    Windows-only library or a third-party parser, and it would make this repo
    impossible to run or test on Linux or in CI. Exporting to CSV is one PowerShell
    command (Get-WinEvent | Export-Csv) and is documented in the README, so the
    cost is one manual step and the benefit is that the tool runs anywhere. That is
    the right trade for a portfolio project, but say so out loud rather than
    letting a reviewer discover it.

    Expected columns (case-insensitive, extra columns ignored):
        TimeCreated, EventID, TargetUserName, IpAddress, LogonType, SubStatus
    """
    events: list[Event] = []
    skipped = 0
    filtered = 0
    samples: list[str] = []

    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.DictReader(fh)
        lower = {}
        if reader.fieldnames:
            lower = {name.lower().replace(" ", ""): name for name in reader.fieldnames}

        def get(row: dict, key: str) -> str:
            real = lower.get(key)
            return (row.get(real, "") or "").strip() if real else ""

        for row in reader:
            event_id = get(row, "eventid")
            if event_id not in (WIN_SUCCESS, WIN_FAILURE):
                skipped += 1
                if len(samples) < 5:
                    samples.append(str(row))
                continue

            logon_type = get(row, "logontype")
            ip = get(row, "ipaddress")
            # "-" and "::1" are Windows' way of saying "not from the network".
            if ip in ("", "-", "::1", "127.0.0.1") or logon_type not in REMOTE_LOGON_TYPES:
                filtered += 1          # understood, but not a remote logon
                continue

            ts = _parse_win_time(get(row, "timecreated"))
            if ts is None:
                skipped += 1
                if len(samples) < 5:
                    samples.append(str(row))
                continue

            if event_id == WIN_SUCCESS:
                outcome = Outcome.SUCCESS
            elif get(row, "substatus").lower() in SUBSTATUS_NO_SUCH_USER:
                outcome = Outcome.INVALID_USER
            else:
                outcome = Outcome.FAILURE

            events.append(Event(
                timestamp=ts,
                source_ip=ip,
                username=get(row, "targetusername").lower() or None,
                outcome=outcome,
                platform=Platform.WINDOWS,
                host=get(row, "computer"),
                raw=",".join(f"{k}={v}" for k, v in row.items() if v),
            ))

    events.sort(key=lambda e: e.timestamp)
    return ParseResult(events, skipped, samples, filtered)


_WIN_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d.%m.%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
]

# Trailing fractional seconds and/or a UTC offset: ".1234567", "Z", "+01:00", " -0500".
_WIN_TIME_SUFFIX = re.compile(r"(?:\.\d+)?\s*(?:Z|[+-]\d{2}:?\d{2})?$")


def _parse_win_time(value: str) -> datetime | None:
    """
    Windows exports timestamps in whatever the machine's locale felt like.

    Note the ambiguity you cannot fix: 03/04/2026 is 3 April or 4 March depending
    on locale, and nothing in the file tells you which. We try day-first before
    month-first and document it. If this mattered for real use you would require
    ISO 8601 input and refuse anything else.

    A UTC offset is dropped, not applied: timestamps are naive wall-clock time
    throughout this project (see the timezone note in events.py).
    """
    value = _WIN_TIME_SUFFIX.sub("", value.strip())
    for fmt in _WIN_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def parse(path: str | Path, assume_year: int | None = None) -> ParseResult:
    """Pick a parser from the file extension. .csv is Windows, anything else syslog."""
    p = Path(path)
    if p.suffix.lower() == ".csv":
        return parse_windows_csv(p)
    return parse_auth_log(p, assume_year)
