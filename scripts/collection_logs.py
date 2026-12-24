#!/usr/bin/env python3
"""Offline evidence audit for managed VM sessions; no guest access or RAM parsing.

python3 scripts/collection_logs.py SESSION [--out NEW.json]
Exit 0 = evidence checks passed, 2 = rejected/incomplete evidence. This verdict
does not admit a session to training: collection.py also checks RAM and features.

The bounds come from the session's own protocol.json (features/audit_policy.py audit_bounds; the metadata
section checks its hash). Every key a check reads is mandatory: a missing one fails that check (or its section),
it never passes on a default. Each condition the audit admits instead of rejecting counts one registered
exception (features/audit_policy.py tolerate); result["tolerated"] holds the counts of LOG_EXCEPTIONS.

Under a schema-3 protocol with the profiles section (protocol v5, package B5b) the traffic logs are those of the
open-loop profiles (scripts/traffic_log.py schemas /2): their header is compared with the protocol and
session.json, a request with an intended client error passes outside the event windows only with exactly that
status (every other request still must be 2xx), the generator's exit code must be the one its request log implies,
nginx and the services are correlated for every route of lab/nginx.conf with the internal calls of
lab/services.py, and the section "realism" refuses a session that misses a realism requirement of proposal 5.7
(traffic_realism:<name>) or whose offered load differs from the plan (proposal 5.3). Since package B16 the request
log's end record, the generator's stop, lies at the post marker or at most scripts/collection.py TRAFFIC_STOP_GRACE_S
after it in the generator's monotonic time (traffic_stop), and summarize binds the records' wall times to the
header's start_unix (scripts/traffic_log.py WALL_CLOCK_TOLERANCE_S).

A session of role test_controls (package B8, design B8 section 1.4) keeps its controls in controls.json. The
section "controls" reads only the three predicates the guest computed for each occurrence (baseline, effect,
cleanup) and whether it ran: the sealed role, no feature is read (skeleton B8 section 4). The guest's health polls
without a request id are admitted inside a control's start and stop calls, as inside an event window; nothing
else is (a control is benign and inert: the service answers as outside every window). The reason names the cause
(finding S1 of the B8 verification, package B10): a negative whose property is seen is negative_with_property, one
whose predicate fails otherwise negative_not_in_place (NEGATIVE_PROPERTY), and an occurrence whose start the return
predicate refused started nothing, so the effect and the cleanup of its stop are not its own.

The restarts (package B12, the lead's answer to Q67, 2026-11-24: v4 failed on a crash loop of a service that the audit
let through). A unit that an event type of the session restarts by design (EVENT_UNITS) is not exempt for the whole
session: its restart is admitted only inside the window of an occurrence of a type that restarts it, and a restart
outside every such window is service_restarted_outside_event, whatever the session's types. The window is the one
every other check of an event uses (event_window: host start - 1 s to host stop done + the session's event_grace_s);
the lead's "start to stop + tail_s" names its tail, which is event_grace_s (events.grace_s of the protocol), not the
protocol's events.tail_s, the planned free time between the last stop and the end of the session (no window). The
source of the time is the session's guest journal segment (guest/journal_segment.json, journalctl -o
short-iso-precise --utc of lab/guest_state.py journal, verified by the section segments): every line of systemd (PID
1) that names the unit (UNIT_LINE), placed at its journal time; all of them, from the session's creation to the end
of the capture, must lie inside such windows. The four keys of the unit in guest/state_before.json and
guest/state_after.json (RESTART_KEYS) say whether it restarted between the two. A restart the audit cannot place in
time is never admitted (fail closed): a line of the unit whose time cannot be read, or a change of the four keys
without a start line of the unit in the segment, is service_restarted, as a restart of a unit no event restarts. The
count of the admitted restarts, event_unit_restarts, is one per window and unit it admitted, and the section
correlation lists them per window.

Package B18 (Q87: the executor's decision, for the lead's review; the lead's rule to Q86): the audit reads the traffic
logs and the guest segments as streams. Before B18 it read the request log four times whole (the generator's exit code,
the section traffic, summarize, realism), held every request record and the decoded nginx and journal segments for the
correlation, and peaked at 8.8 GB on one session of eshop_high at the protocol file's rate beside two lab VMs; the bound
is 1.5 GB. Now the request log is read once into a RequestIndex (only the fields the checks read, in compact columns)
that serves the exit code, the checks of each request and the correlation by rid; summarize and realism read it as a
stream themselves (scripts/traffic_log.py); the segments are verified in chunks (scan_segment) and read line by line
(segment_lines); the manifest counts lines in chunks (line_count). Every check, its order, its problems and its
exceptions are the code's before B18 (scripts/tests/traffic_log_pred_b18.py holds it frozen,
scripts/tests/test_traffic_stream_b18.py compares).
"""
import argparse
from array import array
import codecs
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
import hashlib
import json
import math
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from features.audit_policy import audit_bounds, tolerate
from scripts import audit_v6, host_monitor, traffic_log
from scripts.protocol_v5 import (CONTROL_RECORD_CLASS, CONTROL_ROLE, CONTROLS_SCHEMA, SCHEMA as SCHEMA_3,
                                 plans_events)

SCHEMA = "hyptcn3/collection-logs-audit/1"
REQUIRED = ("preflight_smoke.json", "host_monitor.jsonl", "host_monitor.log", "traffic.json", "traffic.log",
            "traffic_before.json", "traffic_requests.jsonl", "traffic_intervals.jsonl", "capture.log",
            "protocol.json", "domain.xml", "guest/state_before.json", "guest/state_after.json",
            "guest/clock_before.json", "guest/clock_after.json", "guest/pre_segment.json",
            "guest/session_segment.json", "guest/journal_segment.json")
SERVICE_LINE = re.compile(r"python3\[(\d+)\]: .*request rid=(\S+) method=(\S+) path=(\S+) status=(\d+)\s*$")
REQUIRED_UNITS = ("nginx", "postgresql@15-main", "hyptcn-lab@auth", "hyptcn-lab@catalog",
                  "hyptcn-lab@orders", "hyptcn-lab@docs", "hyptcn-lab@worker", "systemd-journald")
APPS = ("hyptcn-lab@auth", "hyptcn-lab@catalog", "hyptcn-lab@orders", "hyptcn-lab@docs", "hyptcn-lab@worker")
SERVICES = ("auth", "catalog", "orders", "docs")  # The HTTP services of lab/services.py PORTS.
# lab/nginx.conf: the service a route reaches, None where nginx answers alone (/, /static/ and every other path).
# The exact locations first, else the longest prefix, as nginx chooses.
NGINX_EXACT = {"/": None, "/healthz": "orders", "/api/orders": "orders", "/api/cart": "orders"}
NGINX_PREFIX = (("/api/catalog", "catalog"), ("/api/auth/", "auth"), ("/api/docs", "docs"), ("/api/reports", "docs"),
                ("/static/", None), ("/", None))
# Units a protocol-v3 event restarts by design (lab/udalosti.py); since package B12 (the lead's answer to Q67) such a
# restart is admitted only inside the window of an occurrence of a type that restarts the unit, and any other restart
# stays a problem.
EVENT_UNITS = {"zla_konfiguracia_sluzby": ("hyptcn-lab@catalog",), "restart_sluzby": ("hyptcn-lab@orders",),
               "restart_databazy": ("postgresql@15-main", *APPS)}
# The keys of a unit in the guest's states (lab/guest_state.py units) that every restart changes.
RESTART_KEYS = ("NRestarts", "InvocationID", "ExecMainPID", "ExecMainStartTimestampMonotonic")
# Package B12: a line of systemd (PID 1) about a unit in the guest's journal ("<time> <host> systemd[1]: <message>",
# journalctl -o short-iso-precise --utc): a stop or start job of the unit ("Stopping <unit>.service - <description>...",
# "Stopped", "Starting", "Started", "Failed to start"), or any message under the unit's name ("<unit>.service:
# Deactivated successfully.", "Main process exited, ...", "Scheduled restart job, ..."). These are the forms of the
# guest's systemd, as the journals of the lab trials hold them (dokazy/skuska_labu/behy). A manager that names a job
# by the description alone names no unit: a restart it logged that way has no line here, and so no time. Groups: the
# time, the job, the unit of a job, the unit of a message.
UNIT_LINE = re.compile(r"^(\S+) \S+ systemd\[1\]: (?:(Starting|Started|Stopping|Stopped|Failed to start) (\S+)\.service"
                       r"(?: - .*|\.\.\.|\.)|(\S+)\.service: .*)$")
# zamok_tabulky restarts nothing: the worker reports the statement timeout and tries again
# (lab/services.py). Its journal line is admitted only inside an event window, like a traceback.
WORKER_ERROR = "worker dependency error: "
NGINX_TIME = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) ")
# vmicollect/src/log.c, text format: "<UTC time with milliseconds>Z <level padded to 5> <message>"; with log.json
# one object {"ts", "level", "msg"} per line.
COLLECTOR_TEXT = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z (DEBUG|INFO |WARN |ERROR) (.*)$")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The exceptions of features/audit_policy.py TOLERATED that this audit admits, in result["tolerated"].
LOG_EXCEPTIONS = ("collector_warnings", "event_traffic_exit", "event_unit_restarts", "event_window_requests",
                  "event_window_health_checks", "event_window_journal", "event_window_nginx_errors")
# The host times of a control's record (scripts/collection.py Controls): its start call, then its stop call.
CONTROL_CALLS = (("host_start_unix", "host_started_unix"), ("host_stop_unix", "host_stopped_unix"))
# A call's window reaches this far beyond its host times: the guest clock may differ from the host's by up to 1 s
# (the bound of guest_clock below), and nginx stamps the guest's polls with the guest's time (executor's judgment,
# the margin an event window has before its start).
CALL_MARGIN_S = 1.0
# The conditions of the paired negative of each control kind that the anomalous property breaks (the negative
# predicates of lab/udalosti.py, effect.evidence.failed; lab/tests/test_kontroly.py checks that the names are the
# guest's): a failed one is the property seen, negative_with_property; any other failed condition, or none named, is a
# negative not in place as designed (its process tree, its program or its state), negative_not_in_place (finding S1 of
# the B8 verification, package B10).
NEGATIVE_PROPERTY = {
    "kontrola_wx_memfd": ("no process of it holds an rwx mapping", "no process of it holds a memfd"),
    "kontrola_modul_jadra": ("the module is not loaded",),
    "kontrola_pocuvajuci_soket": ("nothing listens on the port",),
    "kontrola_zapisovac_pamate": ("no later round rewrote it",),
    "kontrola_davka_procesov": ("it started no process besides the long child",)}


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def upstream(route):
    """The service of lab/services.py that nginx passes a request of this route to; None when nginx answers it."""
    if route in NGINX_EXACT:
        return NGINX_EXACT[route]
    return max((item for item in NGINX_PREFIX if route.startswith(item[0])), key=lambda item: len(item[0]))[1]


def auth_checked(method, route):
    """Whether the service answers this request only after it asked auth about the token (lab/services.py: orders
    for /api/orders and /api/cart, docs for every document and report route it serves)."""
    if route in ("/api/orders", "/api/cart", "/api/docs"):
        return method in ("GET", "POST")
    if route.startswith("/api/docs/") or route.startswith("/api/reports/"):
        return method == "GET"
    return route == "/api/reports" and method == "POST"


def unix(value):
    time = datetime.fromisoformat(value)
    if time.tzinfo is None:
        raise ValueError("timestamp lacks timezone")
    return time.timestamp()


def finite(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("non-finite or non-numeric measurement")
    return value


def event_window(record, grace_s):
    """The event window of one occurrence of a session's events.json, protocol v3: [host_start_unix - 1 s,
    host_stopped_unix + grace_s], grace_s the session's event_grace_s (events.grace_s of its protocol). The log audit
    admits the evidence of the event in it (events below), and the count of the marked rows of the early stop takes
    the same window (scripts/collection.py marked_rows_record, package B9b, F8 of its verification), so the two cannot
    drift. None for an occurrence without its host start or without its host stop done: the log audit names it
    (event_not_started, event_not_stopped) and windows nothing. A time or a grace that is no finite number is
    refused (finite)."""
    if "host_start_unix" not in record or "host_stopped_unix" not in record:
        return None
    return finite(record["host_start_unix"]) - 1, finite(record["host_stopped_unix"]) + finite(grace_s)


def local_file(directory, name, raw_target=None):
    """An evidence file of the session directory; ValueError when its path escapes the directory. raw_target: where
    the session's raw/ link points when the caller reads evidence through it (audit_logs archived_raw), the only
    place outside the directory a member under raw/ may then lie."""
    path = directory / name
    inside = isinstance(name, str) and path.resolve().is_relative_to(
        raw_target if raw_target is not None and Path(name).parts[:1] == ("raw",) else directory.resolve())
    if (not isinstance(name, str) or Path(name).is_absolute() or ".." in Path(name).parts
            or not inside or path.is_symlink()):
        raise ValueError("evidence path escapes session: " + str(name))
    return path


def read_json(path):
    doc = json.loads(path.read_text())
    if not isinstance(doc, dict):
        raise ValueError("expected JSON object: " + str(path))
    return doc


def collector_line(line):
    """(level, message) of one collect.log line in either format of vmicollect/src/log.c; (None, line) otherwise."""
    if line.startswith("{"):
        try:
            doc = json.loads(line)
        except ValueError:
            doc = None
        if type(doc) is dict and type(doc.get("level")) is str and type(doc.get("msg")) is str:
            return doc["level"], doc["msg"]
        return None, line
    match = COLLECTOR_TEXT.match(line)
    return (match[1].strip(), match[2]) if match else (None, line)


def qemu_unswapped(sample):
    """The session VM's QEMU (label qemu in both layouts of collection.monitor_matches) is in this host monitor
    sample and none of its processes has swapped memory; a sample without it proves nothing."""
    procs = sample.get("procs")
    entries = procs.get("qemu") if type(procs) is dict else None
    return (type(entries) is list and bool(entries)
            and all(type(e) is dict and type(e.get("swap_kb")) is int and e["swap_kb"] == 0 for e in entries))


CHUNK_BYTES = 1 << 20  # Package B18: the piece of a file read at a time where only its bytes are counted.


class _Unreadable:
    """A wall time of a request that unix() cannot read, kept as it is: RequestIndex's view reads it again, raising."""
    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value


class RequestIndex:
    """Package B18 (Q87: the executor's decision, for the lead's review): the request log as the session audit reads
    it, from one pass over it as a stream (scripts/traffic_log.py JsonlStream): of every request record only the fields
    the audit reads (OBJECT_FIELDS, NUMBER_FIELDS, and the unix times of TIME_FIELDS as unix() gives them, or the value
    unix() cannot read), in compact columns, the repeated values shared; beside them the first record of the log and its
    phase markers, which the section traffic compares, and the count of its records. Never the records: about 190 bytes
    a request, some 210 MB for the 1.1 million of a session of eshop_high at the rate of the protocol file (the records
    held 8.8 GB before B18; the bound is 1.5 GB). Built once per audit, on the first read (the exit code of the
    generator, else the section traffic), it serves the exit code, the checks of every request with the event windows
    and the correlation by rid. rows() are views of the requests that read as the records do (Row), so every check is
    the code before B18 and gives its results and exceptions; opening or reading the log raises as read_jsonl does."""
    OBJECT_FIELDS = ("rid", "session_id", "run_id", "intended_status", "status", "outcome", "method", "route")
    NUMBER_FIELDS = ("t_start_mono", "t_end_mono", "duration_ms")
    TIME_FIELDS = ("t_start_utc", "t_end_utc")

    def __init__(self, path):
        stream = traffic_log.JsonlStream(path)
        self.first, self.phases, shared = None, [], {}
        self.columns = {name: [] for name in self.OBJECT_FIELDS}
        self.columns.update((name, traffic_log.Values()) for name in self.NUMBER_FIELDS + self.TIME_FIELDS)
        objects = [self.columns[name] for name in self.OBJECT_FIELDS]
        numbers = [self.columns[name] for name in self.NUMBER_FIELDS]
        times = [self.columns[name] for name in self.TIME_FIELDS]
        missing = traffic_log.MISSING
        for _, record in stream:
            if self.first is None:
                self.first = record
            kind = record.get("type")
            if kind == "phase":
                self.phases.append(record)
            if kind != "request":
                continue
            for name, column in zip(self.OBJECT_FIELDS, objects):
                value = record.get(name, missing)
                if name != "rid" and type(value) in (str, int, bool, type(None)):
                    value = shared.setdefault((type(value), value), value)
                column.append(value)
            for name, column in zip(self.NUMBER_FIELDS, numbers):
                column.append(record.get(name, missing))
            for name, column in zip(self.TIME_FIELDS, times):
                value = record.get(name, missing)
                if value is not missing:
                    try:
                        value = unix(value)
                    except Exception:  # noqa: BLE001 - Row.unix reads it again, raising as the check did
                        value = _Unreadable(value)
                column.append(value)
        self.records = stream.records

    def __len__(self):
        return len(self.columns["rid"])

    def __getitem__(self, i):
        return Row(self, i)

    def __iter__(self):
        return (Row(self, i) for i in range(len(self)))


class Row:
    """One request of a RequestIndex as the audit's checks read a request record: row[key] (KeyError where the record
    lacks it), row.get(key) and row.unix(key), which is unix(row[key]) of the code before B18 for t_start_utc and
    t_end_utc: the time unix() gave, or the KeyError or the exception of unix() raised again."""
    __slots__ = ("index", "i")

    def __init__(self, index, i):
        self.index, self.i = index, i

    def __getitem__(self, key):
        value = self.index.columns[key][self.i]
        if value is traffic_log.MISSING:
            raise KeyError(key)
        return value

    def get(self, key, default=None):
        value = self.index.columns[key][self.i]
        return default if value is traffic_log.MISSING else value

    def unix(self, key):
        value = self[key]
        return unix(value.value) if type(value) is _Unreadable else value


def segment_lines(path):
    """Package B18: the lines of a guest segment the section segments verified (a gzip file of UTF-8 text) as
    str.splitlines() of its decoded text gives them, read one line at a time instead of the text whole: each piece up
    to a newline decoded and split, so a carriage return or another line boundary of str.splitlines() inside a line
    splits it as it did."""
    with gzip.open(path, "rb") as stream:
        for line in stream:
            yield from line.decode("utf-8").splitlines()


class _DecodeError(UnicodeDecodeError):
    """The UnicodeDecodeError of bytes.decode("utf-8") of a whole segment, from its decoding piece by piece: the same
    text, its position counted from the start of the segment (package B18; the audit names it)."""

    def __init__(self, error, offset):
        super().__init__(error.encoding, error.object, error.start, error.end, error.reason)
        start, end = offset + error.start, offset + error.end
        self.text = (f"'{error.encoding}' codec can't decode byte 0x{error.object[error.start]:02x} in position "
                     f"{start}: {error.reason}" if end == start + 1 else
                     f"'{error.encoding}' codec can't decode bytes in position {start}-{end - 1}: {error.reason}")

    def __str__(self):
        return self.text


_DecodeError.__name__ = _DecodeError.__qualname__ = "UnicodeDecodeError"  # The name the audit shows, as before B18.


def scan_segment(path, text):
    """Package B18: (bytes, sha256, newlines, whether it ends with one, the decode error) of the decompressed content of
    a gzip file, read in chunks of CHUNK_BYTES, never whole; with text the content is decoded as UTF-8 on the way and
    the error is the UnicodeDecodeError decoding it whole raises (None when it decodes). A gzip error raises as
    reading it whole raised it."""
    digest_, size, newlines, last, error = hashlib.sha256(), 0, 0, b"", None
    decoder = codecs.getincrementaldecoder("utf-8")() if text else None
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(CHUNK_BYTES):
            digest_.update(chunk)
            if decoder is not None and error is None:
                offset = size - len(decoder.getstate()[0])
                try:
                    decoder.decode(chunk)
                except UnicodeDecodeError as found:
                    error = _DecodeError(found, offset)
            size, newlines, last = size + len(chunk), newlines + chunk.count(b"\n"), chunk[-1:]
    if decoder is not None and error is None:
        offset = size - len(decoder.getstate()[0])
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError as found:
            error = _DecodeError(found, offset)
    return size, digest_.hexdigest(), newlines, last == b"\n", error


def line_count(path):
    """Package B18: (newlines, bytes, whether the file ends with a newline) of a file read in chunks of
    CHUNK_BYTES."""
    newlines, size, last = 0, 0, b""
    with open(path, "rb") as stream:
        while chunk := stream.read(CHUNK_BYTES):
            newlines, size, last = newlines + chunk.count(b"\n"), size + len(chunk), chunk[-1:]
    return newlines, size, last == b"\n"


def audit_logs(directory, *, snapshot_times=(), archived_raw=False):
    """The log audit of a session directory. archived_raw: the session's raw/ is the link scripts/collection_archive.py
    reclaim_raw leaves to the verified archive copy, and the evidence under raw/ is read through it (the repeat of
    features/quality.py require_log_audit while the archive is attached, finding S9 of B3, package B9a); the audit of
    a capture never passes it, so there a raw/ that leads out of the session is refused as before."""
    directory = Path(directory).resolve()
    raw_target = (directory / "raw").resolve() if archived_raw and (directory / "raw").is_symlink() else None
    problems = traffic_log.Problems()
    result = {"schema": SCHEMA, "session_dir": str(directory), "sections": {}}
    # Protocol v3: [host start - 1 s, host stop done + grace] of each event. Failures inside a window
    # are expected evidence of the event; outside every window the checks stay as strict as in v2.
    windows, event_types, known_pids = [], [], {}
    # Package B8: [host start - 1 s, host done + 1 s] of each start and stop call of a control; only the guest's
    # health polls without a request id are admitted there (lab/udalosti.py polls them in every control call).
    calls = []
    # Requests inside an event window: one exception each, counted in traffic(); traffic() and correlation()
    # relax their checks for exactly these.
    during = set()
    # Package B12: each unit an event type of the session restarts by design, whether its RESTART_KEYS changed between
    # the guest's states (guest()); correlation() times its restarts in the guest's journal.
    changed_units = {}
    counts = Counter()  # Exceptions admitted, by id of features/audit_policy.py TOLERATED.
    # The session's protocol and its audit bounds (None: schema 1 or 2). Until protocol.json has been read the
    # bounds are unknown and admit nothing. v5: a schema-3 protocol with the profiles section, whose sessions run
    # the open-loop profiles (traffic logs /2).
    protocol, limits, limits_read, v5 = {}, None, False, False
    # Package B18 (Q87): the request log read once as a stream into its RequestIndex, on its first read (the exit code
    # of the generator in metadata, else the section traffic); a log that cannot be read is tried again there.
    request_log = None

    def request_index():
        nonlocal request_log
        if request_log is None:
            request_log = RequestIndex(directory / "traffic_requests.jsonl")
        return request_log

    def in_window(*times):
        return any(lo <= t <= hi for t in times for lo, hi in windows)

    def in_call(*times):
        return any(lo <= t <= hi for t in times for lo, hi in calls)

    def timed_units():
        """Package B12: the units an event type of the session restarts by design (EVENT_UNITS), in REQUIRED_UNITS
        order; only an occurrence with a window counts (events() names one without)."""
        restarted = {unit for kind in event_types for unit in EVENT_UNITS.get(kind, ())}
        return [unit for unit in REQUIRED_UNITS if unit in restarted]

    def admitting_window(unit, stamp):
        """Package B12: the index (in windows) of the first occurrence whose type restarts `unit` and whose window
        holds the journal time `stamp`; None outside every such window. ValueError when the time cannot be read."""
        t = unix(stamp)
        return next((i for i, (kind, (lo, hi)) in enumerate(zip(event_types, windows))
                     if unit in EVENT_UNITS.get(kind, ()) and lo <= t <= hi), None)

    def check(condition, key, detail=None):
        if not condition:
            problems.add(key, detail)

    def section(name, function):
        # Malformed evidence rejects that section, but still checks the others.
        try:
            value = function()
            json.dumps(value, allow_nan=False)
            result["sections"][name] = value
        except (OSError, EOFError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError) as exc:
            problems.add(name + ":unreadable", f"{type(exc).__name__}: {exc}")

    def read_bounds():
        nonlocal protocol, limits, limits_read, v5
        protocol = read_json(directory / "protocol.json")
        v5 = protocol.get("schema") == SCHEMA_3 and "profiles" in protocol
        limits, limits_read = audit_bounds(protocol), True
        return limits

    def metadata():
        meta = read_json(directory / "session.json")
        end = read_json(directory / "end.json")
        check(meta.get("schema") == "hyptcn3/collection-session/2", "session_schema")
        check(end.get("schema") == "hyptcn3/collection-end/2", "end_schema")
        check(meta.get("session_id") == directory.name, "session_identity")
        # capture_session writes "interrupted" always and "error" only when the capture failed.
        check(end.get("completed") is True and end.get("interrupted") is False and "error" not in end,
              "incomplete_capture")
        check("guest_after" in end and "guest_before" in meta
              and audit_v6.same_guest(protocol, meta["guest_before"], end["guest_after"]), "guest_identity_changed")
        for name in ("collector", "traffic", "monitor"):
            rc = end.get(name + "_rc", end.get(name, {}).get("rc"))
            if name == "traffic" and v5:
                # Under v5 host_traffic.py exits 1 when a request did not get its expected result (a 2xx, or the
                # status a deliberate client error intends, proposal 5.3) or no request succeeded, so the code must
                # be the one its request log implies; traffic() judges every such request (inside an event window
                # it is admitted, elsewhere refused). Package B18: its requests are the rows of the RequestIndex.
                rows = request_index()
                unexpected = sum(1 for r in rows if (r.get("outcome") != "ok" if r.get("intended_status") is None
                                                     else r.get("status") != r.get("intended_status")))
                implied = 0 if len(rows) and not unexpected and any(r.get("outcome") == "ok" for r in rows) else 1
                check(type(rc) is int and rc == implied, "child_exit", f"{name}:{rc}")
                continue
            # host_traffic exits 1 after any failed request; outside the event windows those still fail below.
            if name == "traffic" and type(rc) is int and rc == 1 and meta.get("events"):
                tolerate(counts, "event_traffic_exit")
                continue
            check(type(rc) is int and rc == 0, "child_exit", f"{name}:{rc}")
        start, stop = finite(end["measure_start_unix"]), finite(end["measure_end_unix"])
        check(start < stop, "invalid_measure_interval")
        check(all(start <= finite(t) <= stop for t in snapshot_times), "snapshot_outside_measure")
        check(digest(directory / "protocol.json") == meta.get("protocol_sha256"), "protocol_hash")
        return {"session_sha256": digest(directory / "session.json"), "end_sha256": digest(directory / "end.json"),
                "measure_start_unix": start, "measure_end_unix": stop}

    def manifest():
        doc = read_json(directory / "logs_manifest.json")
        end = read_json(directory / "end.json")
        check(doc.get("schema") == "hyptcn3/session-logs/1", "logs_manifest_schema")
        check(digest(directory / "logs_manifest.json") == end.get("logs_manifest_sha256"), "logs_manifest_hash")
        files = doc["files"]
        for name in REQUIRED:
            check(name in files, "missing_manifest_entry", name)
            check(local_file(directory, name).is_file(), "missing_evidence", name)
        verified = 0
        for name, expected in files.items():
            try:
                path = local_file(directory, name, raw_target)
                check(path.stat().st_size == expected["size"] and digest(path) == expected["sha256"],
                      "evidence_hash", name)
                # write_logs_manifest records lines and termination of every .jsonl and .log file. Package B18: counted
                # in chunks (line_count), never read whole.
                if name.endswith((".jsonl", ".log")) or "lines" in expected or "terminated" in expected:
                    lines, size, ends = line_count(path)
                    terminated = not size or ends
                    check(lines == expected.get("lines") and terminated == expected.get("terminated"),
                          "evidence_lines", name)
                    check(terminated, "torn_evidence", name)
                verified += 1
            except (OSError, ValueError, KeyError, TypeError) as exc:
                problems.add("evidence_unreadable", f"{name}:{exc}")
        return {"files_checked": verified, "sha256": digest(directory / "logs_manifest.json")}

    def guest():
        meta = read_json(directory / "session.json")
        before, after = (read_json(directory / "guest" / f"state_{when}.json") for when in ("before", "after"))
        for when, state in (("before", before), ("after", after)):
            check(state.get("schema") == "hyptcn3/guest-state/1", "guest_state_schema", when)
            check(state["boot_id"] == meta["guest_before"]["boot_id"], "guest_boot_changed", when)
            check(state["kernel"] == meta["guest_before"]["kernel"], "guest_kernel_changed", when)
            for unit in REQUIRED_UNITS:
                current = state["units"].get(unit, {})
                check(current.get("ActiveState") == "active" and current.get("Result") == "success",
                      "service_unhealthy", f"{when}:{unit}")
            clock = read_json(directory / "guest" / f"clock_{when}.json")
            check(abs(finite(clock["offset_s"])) <= 1.0 and 0 <= finite(clock["uncertainty_s"]) <= 1.0,
                  "guest_clock", when)
        # A unit an event type of the session restarts by design keeps its RESTART_KEYS unjudged here: the journal
        # pass of correlation() admits its restart only inside the window of an occurrence of such a type and wants a
        # start line of it where they changed (package B12, the lead's answer to Q67). Every other unit keeps them.
        timed = timed_units()
        for unit in REQUIRED_UNITS:
            a, b = before["units"].get(unit, {}), after["units"].get(unit, {})
            kept = all(k in a and k in b and a[k] == b[k] for k in RESTART_KEYS)
            if unit in timed:
                changed_units[unit] = not kept
            else:
                check(kept, "service_restarted", unit)
        for name in SERVICES:
            unit = "hyptcn-lab@" + name
            known_pids.setdefault(name, set()).update(str(state["units"][unit]["ExecMainPID"]) for state in (before, after))
        return {"boot_id": after["boot_id"], "database_before": before["database"],
                "database_after": after["database"], "units_checked": [u for u in REQUIRED_UNITS if u not in timed],
                "units_timed": timed}

    def segments():
        """Package B18 (Q87): each segment file read in chunks (scan_segment), never whole: its size, hash, lines and,
        for a file the correlation reads, that it decodes as UTF-8; files maps each of these to its path, which the
        correlation reads line by line (segment_lines)."""
        files, counts = {}, {}
        for name, schema in (("pre", "hyptcn3/guest-log-segment/1"),
                             ("session", "hyptcn3/guest-log-segment/1"),
                             ("journal", "hyptcn3/guest-journal-segment/1")):
            doc = read_json(directory / "guest" / (name + "_segment.json"))
            check(doc.get("schema") == schema, "segment_schema", name)
            expected_suffixes = ("journal.txt",) if name == "journal" else ("nginx-access.jsonl", "nginx-error.log")
            for suffix in expected_suffixes:
                check(sum(entry["name"].endswith("-" + suffix) for entry in doc["files"]) == 1,
                      "segment_file_missing_or_duplicate", f"{name}:{suffix}")
            for entry in doc["files"]:
                path = local_file(directory, "guest/" + entry["file"])
                check(digest(path) == entry["gz_sha256"] == entry["file_sha256"] and
                      path.stat().st_size == entry["gz_bytes"], "segment_compressed_hash", entry["file"])
                suffix = next((suffix for suffix in expected_suffixes if entry["name"].endswith("-" + suffix)), None)
                size, sha256, lines, ends, undecodable = scan_segment(path, suffix is not None)
                check(size == entry["bytes"] and sha256 == entry["sha256"], "segment_content_hash", entry["file"])
                check(lines == entry["lines"] and (not size or ends) and entry["terminated"] is True,
                      "segment_lines", entry["file"])
                if suffix:
                    if undecodable is not None:
                        raise undecodable  # content.decode("utf-8") of the code before B18
                    files[name + ":" + suffix] = path
                counts[entry["file"]] = entry["lines"]
        return files, counts

    def traffic():
        nonlocal requests
        meta, end = read_json(directory / "session.json"), read_json(directory / "end.json")
        # Package B18 (Q87): the request log's RequestIndex in place of its records, its rows in place of the request
        # records; of the other records the first and the phase markers.
        index = request_index()
        requests = index
        # The protocol decides the schema (/2 for the v5 profiles, /1 otherwise); summarize refuses the other one.
        schema = traffic_log.REQUEST_SCHEMA_2 if v5 else traffic_log.REQUEST_SCHEMA
        summary = traffic_log.summarize(directory / "traffic_requests.jsonl", directory / "traffic_intervals.jsonl",
                                        session_id=directory.name, schema=schema)
        for problem in summary["problems"]:
            problems.add("traffic", problem)
        header = ([index.first] if index.records else [])[0]  # records[0], an IndexError without one
        intervals, _ = traffic_log.read_jsonl(directory / "traffic_intervals.jsonl")
        check("config" in header and "start_unix" in header and intervals[0].get("config") == header["config"]
              and intervals[0].get("start_unix") == header["start_unix"], "traffic_headers_disagree")
        phase_fields = lambda rows: [{k: v for k, v in r.items() if k not in ("schema", "n")}
                                     for r in rows if r.get("type") == "phase"]
        check(phase_fields(index.phases) == phase_fields(intervals), "traffic_phase_times_disagree")
        if v5:
            # The generator's header against the protocol and session.json (design B5b 1.3 and 1.4): the scenario
            # with its profile, intensity and rate (from the protocol, or from the command line where the protocol
            # has none), the session's traffic seeds, the protocol it read, the profile's parameters verbatim, the
            # warmup, the span of its envelope, and the target, summary interval and initial phase of every
            # collection run. Finding F3 of the B5b verification (package B10): every seed of the header, the rate
            # with its source and config.dur equal the traffic block of session.json, from which run_session made
            # the command line (collection.traffic_command), and that block's dur_s is the planned run of the
            # protocol, warmup_s and cycles intervals (collection._v5_traffic). The envelope is not redrawn from the
            # protocol here; its inputs are bound, the frozen generator determines it from them, and a tool outside
            # the measurement code redraws it over the G2 sessions, the rehearsals, and every accepted session of a
            # closed campaign (the lead's answer to Q30, 2026-11-24).
            s = protocol["scenarios"].get(meta["scenario"], {})
            config, run, seeds, rate = header["config"], meta["traffic"], header.get("seeds"), s.get("rate")
            parameters, cycles = header.get("profile_parameters"), meta.get("cycles")
            planned_s = (protocol["warmup_s"] + cycles * protocol["interval_s"]
                         if type(cycles) is int and cycles > 0 else None)
            fields = {
                "profile": header.get("profile") == s.get("profile"),
                "scenario": header.get("scenario") == meta["scenario"],
                "intensity": header.get("intensity") == s.get("intensity"),
                "rate": header.get("rate_source") == run.get("rate_source") and header.get("rate") == run.get("rate")
                and ((header.get("rate_source") == "protocol" and header.get("rate") == rate) if rate is not None
                     else (header.get("rate_source") == "command line" and type(header.get("rate")) in (int, float)
                           and header["rate"] > 0)),
                "seeds": type(seeds) is dict and seeds == run.get("seeds") and type(seeds.get("traffic")) is int
                and seeds["traffic"] == meta["seed"],
                "dur": planned_s is not None and config.get("dur") == run.get("dur_s") == planned_s,
                "protocol_sha256": type(header.get("protocol_sha256")) is str
                and header["protocol_sha256"] == meta.get("protocol_sha256"),
                "profile_parameters": type(parameters) is dict
                and parameters == protocol["profiles"].get(s.get("profile")),
                "warmup_s": header.get("warmup_s") == protocol["warmup_s"] == run.get("warmup_s"),
                "target": config.get("target") == run["target"],
                "summary_interval_s": config.get("summary_interval_s") == run["summary_interval_s"],
                "initial_phase": config.get("initial_phase") == "warmup"}
            for key, good in fields.items():
                check(good, "traffic_config", key)
        else:
            expected = dict(meta["traffic"], seed=meta["seed"], initial_phase="warmup")
            for key in ("target", "profile", "seed", "workers", "burst", "catalog_share", "write_share",
                        "summary_interval_s", "initial_phase"):
                check(key in header["config"] and header["config"][key] == expected[key], "traffic_config", key)
        check([m["phase"] for m in summary["phase_markers"]] == ["measure", "post"], "traffic_phases")
        bounds = {m["phase"]: unix(m["t_utc"]) for m in summary["phase_markers"]}
        check(abs(bounds["measure"] - finite(end["measure_start_unix"])) <= 1 and
              abs(bounds["post"] - finite(end["measure_end_unix"])) <= 1, "traffic_measure_bounds")
        if v5:
            # Package B16 (should_fix 2 of the fifth G0 verification, Q82: the executor's decision, for the lead's
            # review): the generator's stop from above. The order share leaves out the user sessions that start less
            # than D_max before the request log's end record (scripts/traffic_log.py realism), so a stop moved later
            # in both end records and the last interval would keep the buyers it cut. scripts/collection.py stops the
            # generator right after the post marker within TRAFFIC_STOP_GRACE_S, and one that runs longer is killed
            # without an end record: end_mono lies at the post marker's t_mono or at most that much after it, both
            # in the generator's monotonic time. A request log without an end record or with an end_mono that is no
            # number is refused by summarize already (requests:end_missing, requests:end_mono_mismatch).
            from scripts.collection import TRAFFIC_STOP_GRACE_S  # Inside: scripts/collection.py imports this module.
            post = next((m for m in summary["phase_markers"] if m["phase"] == "post"), None)
            stop = (summary["end"]["requests"] or {}).get("end_mono")
            if post is not None and type(stop) in (int, float) and math.isfinite(stop):
                start = post["t_mono"]
                check(type(start) in (int, float) and math.isfinite(start)
                      and start <= stop <= start + TRAFFIC_STOP_GRACE_S, "traffic_stop")
        check(all(bounds["measure"] <= t <= bounds["post"] for t in snapshot_times), "traffic_snapshot_coverage")
        reqs = requests
        for row in reqs:
            check(row.get("session_id") == directory.name and row.get("run_id") == header["run_id"],
                  "request_identity", row.get("rid"))
            check(isinstance(row.get("rid"), str) and bool(row["rid"]), "request_id_missing")
            check(0 <= finite(row["t_start_mono"]) <= finite(row["t_end_mono"]) and finite(row["duration_ms"]) >= 0,
                  "request_timing", row.get("rid"))
            check(row.unix("t_start_utc") <= row.unix("t_end_utc"), "request_wall_clock", row.get("rid"))
            if in_window(row.unix("t_start_utc"), row.unix("t_end_utc")):
                tolerate(counts, "event_window_requests")  # May fail; nginx and services are not correlated.
                during.add(row.get("rid"))
                continue
            if v5 and row.get("intended_status") is not None:
                # A deliberate client error of the v5 profiles (proposal 5.3) passes only with its own status; the
                # success rate is a realism requirement (section realism), not a rule per request.
                check(row.get("status") == row["intended_status"], "intended_status_differs", row.get("rid"))
                continue
            check(row["outcome"] == "ok" and type(row["status"]) is int and 200 <= row["status"] < 300,
                  "request_failed", row.get("rid"))
        status = read_json(directory / "traffic.json")
        before = read_json(directory / "traffic_before.json")
        # host_traffic.py writes both fields in every status: logging_error null, worker_errors 0 when clean.
        check(status.get("final") is True and "logging_error" in status and not status["logging_error"]
              and status.get("worker_errors") == 0, "traffic_status_incomplete")
        check(status.get("session_id") == directory.name and status.get("run_id") == header["run_id"] and
              before.get("run_id") == header["run_id"] and before["started_at"] == status["started_at"],
              "traffic_status_identity")
        check(status["requests"] == status["requests_logged"] == len(reqs) and
              status["ok"] == sum(r["outcome"] == "ok" for r in reqs) and
              status["errors"] == sum(r["outcome"] != "ok" for r in reqs), "traffic_status_counts")
        return summary, reqs

    def correlation(contents, requests):
        """Package B18 (Q87): the requests are the rows of the RequestIndex (an empty list where the section traffic
        could not read the request log), the segments are read line by line (segment_lines). Held besides: the last
        row of each rid (expected), and per row in compact arrays the nginx lines of its rid and the journal lines of
        the service calls the checks below count for it (its service, the token check of auth, the catalog call of
        an order, the health checks), never the lines; of the preflight segment the statuses of the smoke checks'
        rids only. The checks, their order, their problems and their exceptions are the code's before B18."""
        expected = {}  # {r["rid"]: r for r in requests}, as the index of that request
        for i, r in enumerate(requests):
            expected[r["rid"]] = i
        matched, tolerated = array("q", [0]) * len(requests), Counter()
        for line in segment_lines(contents["session:nginx-access.jsonl"]):
            row = json.loads(line)
            check(row.get("schema") == "hyptcn3/nginx-access/1", "nginx_schema")
            rid = row["rid"]
            if (rid == "" and row["method"] == "GET" and row["uri"] == "/healthz"
                    and (in_window(finite(row["msec"])) or in_call(finite(row["msec"])))):
                # lab/udalosti.py polls health with no request id, in an event and in a control's call.
                tolerated["event_health_checks" if in_window(row["msec"]) else "control_health_checks"] += 1
                tolerate(counts, "event_window_health_checks")
                continue
            if rid not in expected:
                problems.add("nginx_unknown_request", rid)
                continue
            i = expected[rid]
            req = requests[i]
            matched[i] += 1
            if rid in during:
                continue  # A client timeout leaves nginx 499 and a late timestamp.
            check(row["forwarded_rid"] == rid and row["status"] == req["status"] and
                  row["method"] == req["method"] and row["uri"] == req["route"], "nginx_mismatch", rid)
            check(req.unix("t_start_utc") - 1 <= finite(row["msec"]) <= req.unix("t_end_utc") + 1,
                  "nginx_timestamp", rid)
        for rid, i in expected.items():
            check(matched[i] == 1, "nginx_request_count", f"{rid}:{matched[i]}")
        smoke = read_json(directory / "preflight_smoke.json")
        check(smoke.get("schema") == "hyptcn3/lab-smoke/1" and smoke["values"].get("order_completed") is True
              and bool(smoke["values"]["checks"]), "preflight_incomplete")
        wanted = {}  # The rids of the smoke checks: the statuses of only these are kept (pre[rid] below).
        try:
            for row in smoke["values"]["checks"]:
                if type(row) is dict and "rid" in row:
                    wanted[row["rid"]] = None
        except Exception:  # noqa: BLE001 - the loop over the smoke checks below raises it at its place
            pass
        pre = {}
        for line in segment_lines(contents["pre:nginx-access.jsonl"]):
            row = json.loads(line)
            rid = row["rid"]
            keep = rid in wanted  # pre[row["rid"]], an unhashable rid raising as there
            status = row["status"]
            if keep:
                pre.setdefault(rid, []).append(status)
        for row in smoke["values"]["checks"]:
            check("expected" in row and row["status"] == row["expected"], "preflight_failed", row["rid"])
            check(pre.get(row["rid"], []) == [row["status"]], "preflight_correlation", row["rid"])
        pids = {name: known_pids[name] for name in SERVICES}
        # Package B18: served(rid, name, method, route, status), the journal lines of a service under one of its pids
        # with that call, read by the checks below for each request in turn: these calls counted per row as the lines
        # go by (in place of a Counter of every line): the request's own call by its service (main), the token check
        # (auth), the catalog call of an order (catalog_calls) and the two health checks of /healthz (health).
        main, auth, catalog_calls, health, service_records = (array("q", [0]) * len(requests),
                                                              array("q", [0]) * len(requests),
                                                              array("q", [0]) * len(requests), Counter(), 0)

        def count_call(i, pid, method, path, status):
            """The served() calls of the checks below that the line (pid, method, path, status) of request i is."""
            req = requests[i]
            try:
                route, own_method, own_status = req["route"], req["method"], req["status"]
                if method == own_method and path == route and status == own_status:
                    name = upstream(route) if v5 else (
                        "auth" if route.startswith("/api/auth/") else "catalog" if route.startswith("/api/catalog")
                        else None if route == "/" else "orders")
                    if name is not None and pid in pids[name]:
                        main[i] += 1
                if (method == "GET" and path == "/api/auth/check" and pid in pids["auth"]
                        and status == (401 if v5 and own_status == 401 else 200)):
                    auth[i] += 1
            except Exception:  # noqa: BLE001 - the checks below raise it for this request, before they read a count
                pass
            if method == "GET" and path == "/healthz" and status == 200:
                for dependency in ("auth", "catalog"):
                    if pid in pids[dependency]:
                        health[(i, dependency)] += 1

        # Package B12: the systemd lines of each unit an event type of the session restarts by design, by the window
        # that admits them (an index of windows), outside every window of a type that restarts it, or without a time;
        # and the units with a start line.
        timed = timed_units()
        admitted, outside, untimed, started = defaultdict(Counter), Counter(), Counter(), set()
        for line in segment_lines(contents["journal:journal.txt"]):
            m = SERVICE_LINE.search(line)
            if m and m[2] in expected:
                i = expected[m[2]]
                status = int(m[5])
                service_records += 1
                count_call(i, m[1], m[3], m[4], status)
                if m[1] in pids["catalog"] and m[3] == "GET" and m[4].startswith("/api/catalog/") and m[5] == "200":
                    catalog_calls[i] += 1
            if re.search(r"Suppressed \d+ messages|Missed \d+ journal messages", line):
                problems.add("journal_error_or_loss", line[:180])
            elif "Traceback (most recent call last)" in line or WORKER_ERROR in line:
                if windows and in_window(unix(line.split(" ", 1)[0])):
                    tolerated["worker_errors" if WORKER_ERROR in line else "journal_tracebacks"] += 1
                    tolerate(counts, "event_window_journal")
                else:
                    problems.add("journal_error_or_loss", line[:180])
            u = UNIT_LINE.match(line)
            unit = u[3] or u[4] if u else None
            if unit in timed:
                try:
                    where = admitting_window(unit, u[1])
                except ValueError:
                    untimed[unit] += 1
                    continue
                if where is None:
                    outside[unit] += 1
                else:
                    admitted[where][unit] += 1
                if u[2] == "Started":
                    started.add(unit)
        # A line outside every window of a type that restarts the unit refuses it by name; a line without a readable
        # time, or a change of its RESTART_KEYS (guest()) without a start line of it, is a restart the audit cannot
        # place in time: refused as any other restart (fail closed). Where the section guest could not be read the
        # change is unknown, and that section refuses the session. Each window counts the units it admitted.
        for unit in timed:
            if outside[unit]:
                problems.add("service_restarted_outside_event", unit)
            if untimed[unit] or changed_units.get(unit) is True and unit not in started:
                problems.add("service_restarted", unit)
        for where in sorted(admitted):
            for unit in admitted[where]:
                tolerate(counts, "event_unit_restarts")

        def served(rid, name, method, route, status, calls):
            """served() of the code before B18 from the counts above: the sum of its Counter over the service's pids,
            whose first lookup of an unhashable call raised a TypeError."""
            if pids[name]:
                hash((rid, next(iter(pids[name])), method, route, status))
            return calls
        for rid, i in expected.items():
            req = requests[i]
            route, method, status = req["route"], req["method"], req["status"]
            if v5:  # Every route of lab/nginx.conf; nginx alone answers /, /static/ and the paths it does not pass.
                name = upstream(route)
            else:
                name = ("auth" if route.startswith("/api/auth/") else "catalog" if route.startswith("/api/catalog")
                        else None if route == "/" else "orders")
            if name is None:
                continue  # nginx serves this route without an API call.
            if rid in during:  # Counted as an exception in traffic().
                tolerated["requests_in_events"] += 1
                tolerated["failed_in_events"] += req["outcome"] != "ok" or not 200 <= req["status"] < 300
                continue
            check(served(rid, name, method, route, status, main[i]) == 1, "service_request_count", rid)
            # orders and docs ask auth about the token first (lab/services.py); a token it refuses is answered 401.
            if (auth_checked(method, route) if v5 else route == "/api/orders"):
                check(served(rid, "auth", "GET", "/api/auth/check", 401 if v5 and status == 401 else 200,
                             auth[i]) == 1, "service_auth_call", rid)
            if route == "/api/orders" and method == "POST" and status == 201:
                check(catalog_calls[i] == 1, "service_catalog_call", rid)
            if route == "/healthz":
                for dependency in ("auth", "catalog"):
                    check(served(rid, dependency, "GET", "/healthz", 200, health[(i, dependency)]) == 1,
                          "service_health_call", f"{rid}:{dependency}")
        for line in segment_lines(contents["session:nginx-error.log"]):
            # nginx writes guest local time; the lab guest runs in UTC.
            m = NGINX_TIME.match(line)
            stamp = m and datetime.strptime(m[1], "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            if stamp and windows and in_window(stamp, stamp + 1):
                tolerated["nginx_error_lines"] += 1
                tolerate(counts, "event_window_nginx_errors")
            elif line.strip():
                problems.add("nginx_error_log_nonempty", line[:180])
        return {"requests": len(expected), "nginx_matched_once": sum(matched[i] == 1 for i in expected.values()),
                "service_records": service_records, "preflight_requests": len(smoke["values"]["checks"]),
                **({"tolerated_in_events": dict(tolerated)} if windows or calls else {}),
                # Package B12: per window that admitted a restart, its type and the systemd lines of each unit in it.
                **({"event_unit_restarts": [{"window": where, "type": event_types[where],
                                             "units": dict(admitted[where])} for where in sorted(admitted)]}
                   if timed else {})}

    def monitor():
        end = read_json(directory / "end.json")
        summary = host_monitor.summarize(directory / "host_monitor.jsonl", end["measure_start_unix"], end["measure_end_unix"])
        for problem in summary["problems"]:
            problems.add("monitor", problem)
        records = [json.loads(line) for line in (directory / "host_monitor.jsonl").read_text().splitlines()]
        samples = [r for r in records if r.get("type") == "sample"]
        check(records[0].get("session_id") == directory.name, "monitor_session_identity")
        check(records[-1].get("type") == "end" and records[-1].get("clean") is True and
              records[-1].get("samples") == len(samples) and bool(samples), "monitor_end_counts")
        check(all(b["i"] > a["i"] and finite(b["t_mono"]) > finite(a["t_mono"])
                  and unix(b["t_utc"]) > unix(a["t_utc"]) for a, b in zip(samples, samples[1:])), "monitor_order")
        # Proposal 6.2: swapped QEMU memory stalls a full snapshot (missed slots of campaigns v4 and v4c).
        check(all(qemu_unswapped(sample) for sample in samples), "qemu_swap")
        return summary

    def collector():
        capture = read_json(directory / "raw/capture.json")["values"]
        meta = read_json(directory / "session.json")
        log = (directory / "raw/collect.log").read_text()
        check(log.endswith("\n"), "collector_torn_log")
        ends = re.findall(r"koniec: (\d+) snimok, (\d+) chyb, (\d+) zmeskanych slotov", log)
        check(len(ends) == 1, "collector_end_missing_or_duplicate")
        if ends:
            snapshots, errors, skipped = map(int, ends[-1])
            check(snapshots == meta["cycles"] == capture["snapshots"] == capture["requested_cycles"],
                  "collector_snapshot_count")
            check(errors == skipped == 0, "collector_errors_or_missed_slots")
        check(capture["collector_exit_code"] == 0, "collector_exit_code")
        check(capture["collector_sha256"] == meta["collector_sha256"], "collector_hash")
        lines = [(line, *collector_line(line)) for line in log.splitlines()]
        errors = [line for line, level, _ in lines if level == "ERROR" or re.search(r"\sERROR\s", line)]
        check(not errors, "collector_error_log")
        warnings = [(line, message) for line, level, message in lines
                    if level == "WARN" or level is None and re.search(r"\sWARN\s", line)]
        # Proposal 6.2: a warning no pattern of warnings_allowed matches in full rejects (null: none matches).
        # Protocols of schema 1 and 2 have no bounds: their warnings are recorded only.
        if limits is not None or not limits_read:
            allowed = limits["warnings_allowed"] if limits else None
            for _, message in warnings:
                if any(re.fullmatch(pattern, message) for pattern in allowed or ()):
                    tolerate(counts, "collector_warnings")
                else:
                    problems.add("collector_warning_unlisted", message[:180])
        return {"sha256": digest(directory / "raw/collect.log"), "warnings": [line for line, _ in warnings],
                "errors": errors, "end": ends[-1] if ends else None}

    def events():
        meta = read_json(directory / "session.json")
        doc = read_json(directory / "events.json")
        check(doc.get("schema") == "hyptcn3/session-events/1", "events_schema")
        # Every key of each planned event in session.json (under schema 3 the items of the plan as they are: type,
        # class, start_s, duration_s, start_phase_s, stop_phase_s; at least the first four) has the same value in
        # its record of events.json.
        planned = meta["events"]
        check(type(planned) is list and len(planned) == len(doc["events"]) and all(
            type(item) is dict and {"type", "class", "start_s", "duration_s"} <= set(item) and type(record) is dict
            and all(key in record and record[key] == item[key] for key in item)
            for item, record in zip(planned, doc["events"])), "events_differ_from_plan")
        for record in doc["events"]:
            check(record.get("executed") is True, "event_not_executed", record["type"])
            # The predicate of the event type fills effect (package B5): {"ok": bool, "predicate": str, ...}.
            effect = record.get("effect")
            check(type(effect) is dict and effect.get("ok") is True, "event_without_effect", record["type"])
            if "host_start_unix" not in record:
                problems.add("event_not_started", record["type"])
                continue
            if "host_stopped_unix" not in record:
                problems.add("event_not_stopped", record["type"])
                continue
            windows.append(event_window(record, meta["event_grace_s"]))
            event_types.append(record["type"])
            # The deployed guest script must be the one hashed at session start: a SHA-256 on both sides.
            script = meta["source_sha256"].get("lab/udalosti.py")
            check(type(script) is str and SHA256.fullmatch(script) is not None
                  and all(type(record.get(step)) is dict and record[step].get("script_sha256") == script
                          for step in ("start", "stop")), "event_script_differs", record["type"])
            for state in (record.get("start", {}), record["stop"]):
                for name in SERVICES:
                    pid = state.get("units", {}).get("hyptcn-lab@" + name, {}).get("ExecMainPID")
                    if pid and pid != "0":
                        known_pids.setdefault(name, set()).add(str(pid))
        return {"events": len(doc["events"]), "executed": sum(r.get("executed") is True for r in doc["events"]),
                "windows": windows, "types": event_types}

    def controls():
        """Package B8 (design B8 1.4): the records of controls.json against the planned controls of session.json,
        and for each occurrence whether it ran and the guest's three predicates, nothing else (the sealed role)."""
        meta = read_json(directory / "session.json")
        if not (directory / "controls.json").is_file():
            raise ValueError("no controls.json")  # Finding S2 of B3: as an events.json missing in an event session.
        doc = read_json(directory / "controls.json")
        check(doc.get("schema") == CONTROLS_SCHEMA, "controls_schema")
        # Every key of each planned control (as the plan states it) has its value in the record, but its class A or
        # B, which the record keeps as kind_class; the record's class is the occurrence's by its polarity.
        planned, records = meta["controls"], doc["controls"]
        check(type(planned) is list and type(records) is list and len(planned) == len(records) and all(
            type(item) is dict and type(record) is dict
            and all(key in record and record[key] == item[key] for key in item if key != "class")
            and record.get("kind_class") == item.get("class")
            and record.get("class") == CONTROL_RECORD_CLASS.get(item.get("polarity"))
            for item, record in zip(planned, records)), "controls_differ_from_plan")
        # The level part of the return predicate is judged once the protocol has a tolerance (design B8 1.3).
        tolerance = protocol.get("controls", {}).get("baseline") if type(protocol.get("controls")) is dict else None
        script = meta["source_sha256"].get("lab/udalosti.py")
        for record in records:
            kind = record.get("kind")
            times = [record.get(key) for pair in CONTROL_CALLS for key in pair]
            check(record.get("executed") is True and all(type(t) in (int, float) and math.isfinite(t) for t in times),
                  "control_not_executed", kind)
            baseline = record.get("baseline")
            level = baseline.get("level") if type(baseline) is dict else None
            check(type(baseline) is dict and baseline.get("ok") is True
                  and (tolerance is None or type(level) is dict and level.get("judged") is True),
                  "control_without_baseline", kind)
            # A start the return predicate refused started nothing (lab/udalosti.py control_start), so the stop that
            # follows it stopped nothing: its effect and its cleanup are not the occurrence's (finding S1 of B8).
            start = record.get("start")
            refused = (type(start) is dict and start.get("started") is False and type(baseline) is dict
                       and baseline.get("ok") is False)
            effect = record.get("effect")
            effective = type(effect) is dict and effect.get("ok") is True
            if refused:
                pass
            elif record.get("polarity") == "negative":  # Its tree ran and the property was absent (skeleton B8 §2).
                if not effective:
                    evidence = effect.get("evidence") if type(effect) is dict else None
                    failed = evidence.get("failed") if type(evidence) is dict else None
                    named = failed if type(failed) is list and all(type(x) is str for x in failed) else []
                    seen = [x for x in named if x in NEGATIVE_PROPERTY.get(kind, ())]
                    if seen:
                        problems.add("negative_with_property", kind)
                    if len(seen) < len(named) or not named:
                        problems.add("negative_not_in_place", kind)
            else:
                check(effective, "control_without_effect", kind)
            cleanup = record.get("cleanup")
            check(refused or type(cleanup) is dict and cleanup.get("ok") is True, "control_not_cleaned", kind)
            # The deployed guest script must be the one hashed at session start, as for an event.
            check(type(script) is str and SHA256.fullmatch(script) is not None
                  and all(type(record.get(step)) is dict and record[step].get("script_sha256") == script
                          for step in ("start", "stop")), "control_script_differs", kind)
            for start, done in CONTROL_CALLS:
                if all(type(record.get(key)) in (int, float) and math.isfinite(record[key]) for key in (start, done)):
                    calls.append((record[start] - CALL_MARGIN_S, record[done] + CALL_MARGIN_S))
        return {"controls": len(records), "executed": sum(r.get("executed") is True for r in records
                                                          if type(r) is dict), "calls": calls}

    section("audit_bounds", read_bounds)
    section("metadata", metadata)
    section("manifest", manifest)
    try:
        meta = read_json(directory / "session.json")
        planned, controlled = "events" in meta, "controls" in meta or meta.get("role") == CONTROL_ROLE
    except (OSError, ValueError):
        planned = controlled = False  # The metadata section has already recorded why.
    # A protocol that plans events plans them for each of its sessions (collection.run_session): a session.json
    # without them fails the events section instead of skipping it (under schema 3: per_session above 0).
    if planned or plans_events(protocol):
        section("events", events)
    # A session of test_controls holds its planned controls (package B8): without them the section fails too.
    if controlled:
        section("controls", controls)
    section("guest", guest)
    contents, requests = {}, []

    def read_segments():
        nonlocal contents
        contents, counts = segments()
        return {"lines": counts}

    def read_traffic():
        nonlocal requests
        summary, requests = traffic()
        return summary

    def realism():
        """Protocol v5: the realism requirements of proposal 5.7 and the offered-load check of proposal 5.3
        (scripts/traffic_log.py realism) over the measure phase, outside the event windows where they judge the
        lab's answers."""
        meta = read_json(directory / "session.json")
        found = traffic_log.realism(directory / "traffic_requests.jsonl", directory / "traffic_intervals.jsonl",
                                    protocol, meta["scenario"], windows=windows)
        for requirement in found["requirements"]:
            check(requirement["ok"], "traffic_realism", requirement["name"])
        check(found["offered_load"]["ok"], "offered_load_differs_from_plan")
        return found

    section("segments", read_segments)
    section("traffic", read_traffic)
    if v5:
        section("realism", realism)
    section("correlation", lambda: correlation(contents, requests))
    section("monitor", monitor)
    section("collector", collector)
    result.update(problems=problems.result(), problem_counts=dict(problems.counts), accepted=not problems.counts,
                  tolerated={name: counts[name] for name in LOG_EXCEPTIONS},
                  note="Evidence only. RAM, feature coverage and model validation require separate checks.")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    result = audit_logs(args.directory)
    result["date"] = datetime.now(timezone.utc).isoformat()
    result["auditor_sha256"] = {str(p.relative_to(ROOT)): digest(p) for p in
                               (Path(__file__), ROOT / "scripts/traffic_log.py", ROOT / "scripts/host_monitor.py",
                                ROOT / "features/audit_policy.py", ROOT / "scripts/protocol_v5.py")}
    if args.out:
        with args.out.open("x") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
        print(json.dumps({"report": str(args.out), "accepted": result["accepted"], "problems": result["problems"]}))
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False))
    return 0 if result["accepted"] else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
