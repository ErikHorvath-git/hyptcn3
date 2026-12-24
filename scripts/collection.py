#!/usr/bin/env python3
"""Plan, capture and audit benign research sessions. Never runs attack samples.

Original protocol tooling for hyptcn3. Data and verdicts are written exclusively;
failed sessions remain on disk. Run audit again with a new output name.
"""
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
import fcntl
import functools
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from features.contract import validate_sidecar
from features.archive import load, save
from features.snapshot import retazec, MENA
from features.windows import snimky_z_matice
from features.perbin import FeatureError
from features.windows import WindowError
from features.quality import protocol_policy, coverage_gate, invalid_rows_rule, tolerated_invalid_rows
# ideal_windows is kept for a tracked record script under data/results, which reads it from this module.
from features.coverage import ideal_windows, scorable_windows
from features.acceptance import assignment, flagged_seq, judge, periodic_run, protocol_reachability, spacing_mode
from features.audit_policy import audit_bounds, event_types, exceptions_record, register, tolerate
from features.qualification import column_summary
from scripts.collection_logs import audit_logs, event_window, line_count
from scripts import audit_v6, protocol_v5
from lab.udalosti import CONTROLS as CONTROL_TYPES, TYPES as EVENT_TYPES

DEFAULT = ROOT / "config/collection-v2.json"
COLLECTIONS = ROOT / "data/collections"  # Global lock; diagnostics only change the session base.
DIAGNOSTICS = ROOT / "data/diagnostics"
DUMMY_PREFIX = "dummy-"  # A dummy test's output base: data/collections/dummy-* (features/dataset.py DUMMY_PREFIX).
DUMMY_SELFTESTS = COLLECTIONS / "dummy-v6" / "selftest"  # The audit self-test records of a dummy protocol.
SESSION_SCHEMA = "hyptcn3/collection-session/2"
END_SCHEMA = "hyptcn3/collection-end/2"
MEASUREMENT_DIRS = ("features", "guestparse", "safeguard", "scripts", "lab", "vmicollect")
SOURCE_SUFFIXES = (".py", ".c", ".h", ".sh", ".sql", ".conf", ".service")
# Reporting/documentation tools do not take part in capture, audit or archival.
NOT_MEASUREMENT = {"scripts/campaign_report.py", "scripts/gen_prirucka.py", "scripts/check_claims.sh",
                   "scripts/check_prirucka.sh",
                   # Keeps the chain of readiness records; each record stores this file's own hash.
                   "scripts/gates.py",
                   # Drives the lab test on a VM outside every session (harness chapter 5, point 11); no session
                   # is captured, checked or archived by it, and its record is evidence of no criterion.
                   "scripts/lab_trial.py"}
# Measured 2026-10-20 on the working SSD with fsync: full snapshots took
# 4.7-10.7 s (period 5 s) after sustained delta writes. Without fsync a
# snapshot is published from the page cache; its SHA-256 (sidecar) is re-checked
# by the audit and by the fsynced, decompression-verified archive. A crash can
# lose an unarchived session, which then is incomplete - never silently accepted.
COLLECTOR_FSYNC = False
# The collector's sampling cycle does no file I/O: its writer thread creates,
# writes, hashes and renames snapshots and sidecars, and its log thread writes
# collect.log (campaign benign-v4-20261022 lost a slot when a cycle waited on SSD
# writeback). mlockall keeps the collector's own memory (queue, buffers, code)
# resident, so a cycle takes no page fault or swap-in on it; reading guest RAM can
# still fault in swapped-out QEMU pages (vm.swappiness 1 and the prefault step).
COLLECTOR_MLOCK = True
TASKS_WALK_RULE = (
    "package F (the owner's decision 2026-12-08T17:50Z, the lead's answers to Q141 and Q142): the eBPF backend cannot "
    "pause the VM, so a snapshot reads the guest's task_struct pages hundreds of ms apart and init_task.tasks comes "
    "out torn under fork/exit load (campaign 20261207T082923846959Z_server-normal-v5, corp_high, Q140). Under protocol "
    "schema 3 the collector walks init_task.tasks itself right after every snapshot, node by node through read_pa "
    "(vmicollect tasks_walk), at most TASKS_WALK_ATTEMPTS walks of at most TASKS_WALK_LIMIT nodes, and writes the walk "
    "as a layer of the snapshot's sidecar that guestparse prefers when it closed; the VM is never paused. Its inputs "
    "come from the guest of this boot (labctl anchor, ANCHOR_RULE: KASLR moves the kernel at every boot) and the "
    "offsets of struct task_struct from the session's profile; a missing input refuses the session, never a guess")
TASKS_WALK_ATTEMPTS = 3  # The lead's answer to Q141: at most 3 walks per snapshot.
TASKS_WALK_LIMIT = 1024  # ~136 tasks in the lab guest (Q141); every queue slot of the collector holds this many
# nodes of 40 B in locked memory (vmicollect output.c), so 8192 (guestparse processes) would shrink the writer queue.
# A longer list stops the walk ("strop") and the row falls back to the rules over the snapshot.
TASKS_WALK_FIELDS = ("tasks", "pid", "tgid", "comm", "mm")


def tasks_walk_inputs(anchor, profile_dir):
    """TASKS_WALK_RULE: the collector's tasks_walk section from the guest's anchor of this boot (labctl anchor) and
    the profile's struct task_struct: init_task's VA and PA, the PA of the variable page_offset_base (the collector
    reads its value at every walk) and the five offsets. The kernel image is linear: PA = VA - _text + 'Kernel code'."""
    from guestparse.profile import Profile
    need = ("boot_id", "kernel_code_pa", "text_va", "init_task_va", "page_offset_base_va")
    if type(anchor) is not dict or any(type(anchor.get(key)) is not (str if key == "boot_id" else int)
                                       or not anchor[key] for key in need):
        raise ValueError(f"tasks_walk: the guest's anchor lacks one of {need}: {anchor!r}")
    offsets = {name: Profile.from_dir(str(profile_dir)).member("task_struct", name) for name in TASKS_WALK_FIELDS}
    missing = [name for name, offset in offsets.items() if type(offset) is not int]
    if missing:
        raise ValueError("tasks_walk: the profile has no task_struct." + ", task_struct.".join(missing))

    def pa(va):
        if not anchor["text_va"] <= va:
            raise ValueError(f"tasks_walk: 0x{va:x} lies below _text 0x{anchor['text_va']:x}")
        return va - anchor["text_va"] + anchor["kernel_code_pa"]

    config = {"enabled": "true", "init_task_va": anchor["init_task_va"], "init_task_pa": pa(anchor["init_task_va"]),
              "page_offset_base_pa": pa(anchor["page_offset_base_va"]),
              **{f"off_{name}": offsets[name] for name in TASKS_WALK_FIELDS},
              "limit": TASKS_WALK_LIMIT, "max_attempts": TASKS_WALK_ATTEMPTS}
    return {"schema": "hyptcn3/tasks-walk-inputs/1", "rule": TASKS_WALK_RULE, "anchor": anchor, "config": config,
            "env": " ".join(f"{key}={value if type(value) is str else hex(value) if key.endswith(('_va', '_pa')) else value}"
                            for key, value in config.items())}


def tasks_walk_for_session(anchor, profile_dir, metadata):
    """TASKS_WALK_RULE: tasks_walk_inputs of a session, refused when the anchor is of another boot than the session's
    guest (metadata guest_before boot_id), since the kernel's place changes with every boot (KASLR)."""
    walk = tasks_walk_inputs(anchor, profile_dir)
    if walk["anchor"]["boot_id"] != metadata["guest_before"]["boot_id"]:
        raise ValueError(f"tasks_walk: the anchor is of boot {walk['anchor']['boot_id']}, the session's guest "
                         f"of boot {metadata['guest_before']['boot_id']}")
    return walk


# The log audit rejects a guest clock offset above 1 s at either end. Measured
# drift was below 0.04 s/h (2026-10-20), so a session synchronized to 0.25 s
# keeps that margin for its whole hour.
CLOCK_SYNC_S = .25
# Package B16 (should_fix 2 of the fifth G0 verification, Q82: the executor's decision, for the lead's review): the
# grace of the traffic generator's stop. After the capture, capture_session sends SIGUSR2 (the generator's post
# marker) and at once stops the generator with stop_child: SIGTERM, and SIGKILL when it has not exited this long
# after; a generator that runs longer is killed and writes no end record. So the session audit refuses a request log
# whose end record's end_mono lies before the post marker's t_mono or more than this after it
# (scripts/collection_logs.py traffic_stop). scripts/lab_trial.py drains longer (its DRAIN_S and STOP_GRACE_S), so
# scripts/traffic_log.py summarize has no such bound.
TRAFFIC_STOP_GRACE_S = 30
VM_NAME = r"[a-z0-9]{1,16}"
# Session base of a multi-VM capture outside a campaign (pilot); not a valid campaign name.
STANDALONE = "_bez-kampane"
# Why a campaign session is not used; the first one is what a rule without "covers" replaces.
REPLACEMENT_CAUSES = ("audit_rejected", "capture_incomplete")


def digest(path):
    with Path(path).open("rb") as stream:
        value = hashlib.file_digest(stream, "sha256").hexdigest()
        drop_cache(stream.fileno())
        return value


DROP_CACHE_MIN = 16 << 20


def drop_cache(fd):
    """Release the page cache of a large file just read or written (best effort).

    Campaign normal-v4-20261115: hashing, auditing and archiving a 17 GB session
    filled the page cache, the kernel swapped the idle QEMU of the other VM to
    the HDD, and that VM's guest agent and collector then missed their deadlines.
    """
    try:
        if os.fstat(fd).st_size >= DROP_CACHE_MIN:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except (OSError, AttributeError):
        pass


# Background work beside another VM's capture (audit, archive compression): lowest
# CPU and best-effort IO priority. As root the audit also gets its own transient
# scope whose memory (including its page cache) is capped and never swapped, so the
# kernel reclaims inside the scope instead of pushing other VMs' QEMU to swap.
BACKGROUND_NICE = ["nice", "-n", "19", "ionice", "-c", "2", "-n", "7"]
BACKGROUND_SCOPE = ["systemd-run", "--scope", "--quiet", "--collect",
                    "-p", "MemoryHigh=3G", "-p", "MemorySwapMax=0",
                    "-p", "CPUWeight=20", "-p", "IOWeight=20", "--"]


def background_command(command):
    prefix = BACKGROUND_NICE if all(shutil.which(c) for c in ("nice", "ionice")) else []
    if os.geteuid() == 0 and shutil.which("systemd-run"):
        prefix = BACKGROUND_SCOPE + prefix
    return [*prefix, *map(str, command)]


def write_json(path, doc):
    with Path(path).open("x") as stream:
        json.dump(doc, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")


def protocol(path):
    p = json.loads(Path(path).read_text())
    schema3 = type(p) is dict and p.get("schema") == protocol_v5.SCHEMA
    if schema3:
        # Schema 3 is the v5 layout: no unknown and no missing key, and well-formed v5 sections. Balance, role sizes,
        # the place of null values and the gate's binding to invalid_rows.max are the self-check's (selfcheck).
        protocol_v5.check_layout(p)
    protocol_policy(p)
    coverage_gate(p)
    for key in ("interval_s", "window_rows", "full_every", "cycles", "pilot_cycles", "bin_bytes"):
        if type(p[key]) is not int or p[key] < 1:
            raise ValueError("invalid " + key)
    if p.get("stride") != 1:
        raise ValueError("collection and live scoring require stride 1")
    if not p["interval_s"] < p["max_gap_s"] < 2 * p["interval_s"]:
        raise ValueError("gap must distinguish a missed sampling slot")
    if p["full_every"] <= p["window_rows"] or p["pilot_cycles"] <= p["full_every"] + p["window_rows"]:
        raise ValueError("pilot must cover two full snapshots and score after both")
    # Schema 3 states the bounds of the audit checks and the register of what the audit admits; both readers
    # refuse a missing or malformed section, and older schemas carry neither (features/audit_policy.py).
    audit_bounds(p)
    register(p)
    # A faultless session of each assigned length must be acceptable, decided as the audit decides it.
    for case in protocol_reachability(p):
        if case["case"] == "clean" and not case["accepted"]:
            raise ValueError("score coverage gate is unreachable for " + case["key"])
    if p["bin_bytes"] != 16777216:
        raise ValueError("capture runner currently supports 16 MiB bins")
    if "events" in p and not schema3:  # Schema 3 events are checked by protocol_v5.check_layout.
        check_events(p)
    if "vms" in p:
        check_vms(p)
    if "replacement" in p:
        check_replacement(p)
    if "invalid_rows" in p:
        check_invalid_rows(p)
    return p


def check_invalid_rows(p):
    """Pre-registered tolerance of a few rows whose traversal did not close (owner, 2026-11-17).

    Without the key every invalid row rejects the session. With it a session of a role
    the protocol plans, or a diagnostic session, is admitted when at most `max` rows are
    invalid, each only because one of the named traversals did not close (no RAM read
    error or zero fill), and the score coverage gate still holds; a pilot, and a session
    whose role the protocol does not assign, gets no tolerance (features/acceptance.py,
    assignment). Invalid rows are never scored (their windows are not scorable) and the
    audit lists them.

    One invalid row away from the others costs window_rows + 1 windows: the row itself
    and the window_rows rows that refill the buffer. Protocol version 3 therefore
    requires that a full session with `max` such rows, placed where they cost the most,
    is still accepted (features/acceptance.py decides it as it decides a real session);
    under version 2 the two rules could contradict each other (v4: 3 rows allowed,
    1 passed the gate).
    """
    invalid_rows_rule(p)  # The shape check is shared with every reader of the rule (features/quality.py).
    if p["schema"] == "hyptcn3/collection-protocol/3":
        if any(case["case"] == "worst" and not case["accepted"] for case in protocol_reachability(p)):
            raise ValueError("invalid_rows.max is unreachable under the score coverage gate")


def check_replacement(p):
    """Pre-registered rule for sessions the campaign cannot use (scripts/campaign.py reject).

    Without the key nothing is ever replaced. The only rule: at most max_per_campaign
    such sessions of a campaign are captured again, each as the same assignment
    (VM, role, group, scenario, seed) in the same group boot; under schema 3 as the
    next attempt of protocol_v5.replacement (new times and traffic seed, package B9,
    collection.py run --attempt). "covers" names the
    causes the rule applies to; without it only audit rejections, as before:
      audit_rejected      the capture completed and its audit rejected it
      capture_incomplete  the measured phase started but the capture did not complete
                          (collector failure, interruption, guest change); replaced only
                          while the group's boot and QEMU process are still the recorded
                          ones - after a reboot or restart the group's boot is gone and
                          the campaign stops
    All causes share the one per-campaign maximum. Under schema 3 the maximum may be null until stage G3b
    determines it (proposal 7.5).
    """
    r = p["replacement"]
    limit = r.get("max_per_campaign") if type(r) is dict else None
    if p.get("schema") == protocol_v5.SCHEMA and type(r) is dict and "covers" not in r:
        raise ValueError("missing protocol key: replacement.covers")  # Schema 3 states every cause (no default).
    if (type(r) is not dict
            or not {"max_per_campaign", "same"} <= set(r) <= {"max_per_campaign", "same", "covers", "note"}
            or not (type(limit) is int and limit >= 0 or limit is None and p.get("schema") == protocol_v5.SCHEMA)
            or type(r["same"]) is not list or sorted(map(str, r["same"])) != ["role", "scenario", "vm"]):
        raise ValueError("invalid replacement rule")
    covers = r.get("covers", list(REPLACEMENT_CAUSES[:1]))
    if (type(covers) is not list or not covers or len(set(map(str, covers))) != len(covers)
            or not set(map(str, covers)) <= set(REPLACEMENT_CAUSES)):
        raise ValueError("invalid replacement rule")


def check_vms(p):
    """Several lab VMs measured concurrently on one host, each with its own domain and host port."""
    rows = p["vms"]
    if "domain" in p or "target" in p or type(rows) is not list or not rows:
        raise ValueError("a protocol names either vms or one domain/target")
    for row in rows:
        if (type(row) is not dict or set(row) != {"name", "domain", "port"}
                or type(row["name"]) is not str or not re.fullmatch(VM_NAME, row["name"])
                or type(row["domain"]) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,50}", row["domain"])
                or type(row["port"]) is not int or not 1024 <= row["port"] <= 65535):
            raise ValueError("invalid VM in protocol")
    if any(len({row[key] for row in rows}) != len(rows) for key in ("name", "domain", "port")):
        raise ValueError("VM names, domains and ports must be unique")
    # A schema-3 role may plan no group at all (a test protocol's test_controls); the self-check judges sizes.
    planned = [n for n in p["roles"].values() if n or p.get("schema") != protocol_v5.SCHEMA]
    if any(count < len(rows) for count in planned):
        raise ValueError("every role needs a boot group on every VM")


def vms(p):
    """VMs of a protocol; a protocol with one domain/target is one unnamed VM (original layout)."""
    if "vms" not in p:
        return [{"name": None, "domain": p["domain"], "target": p["target"]}]
    return [{**row, "target": f"http://127.0.0.1:{row['port']}"} for row in p["vms"]]


def for_vm(p, name):
    """The protocol as seen by one VM's capture: its domain and target under the single-VM keys."""
    rows = {row["name"]: row for row in vms(p)}
    if name not in rows:
        raise ValueError("protocol has no VM " + str(name) if name is not None else
                         "protocol names several VMs; choose one of: " + ", ".join(rows))
    if name is None:
        return p
    return {**p, "vm": name, "domain": rows[name]["domain"], "target": rows[name]["target"], "port": rows[name]["port"]}


def labctl_args(p):
    """labctl options selecting this VM (the unnamed VM keeps labctl's original defaults)."""
    return ["--domain", p["domain"], *(["--vm", p["vm"], "--port", str(p["port"])] if p.get("vm") else [])]


EVENT_KEYS = {"note", "classes", "per_session", "duration_s", "first_s", "min_gap_s", "tail_s", "grace_s", "pilot"}


def check_events(p):
    """Protocol v3: benign operational events scheduled inside the measured interval."""
    e = p["events"]
    if set(e) - {"pilot_controls"} != EVENT_KEYS or not e["classes"] or not set(e["classes"]) <= set(EVENT_TYPES):
        raise ValueError("invalid event configuration")
    controls = e.get("pilot_controls", [])
    if not isinstance(controls, list) or any(
            not isinstance(c, dict) or set(c) != {"type", "start_s", "duration_s"} or c["type"] not in CONTROL_TYPES
            or any(type(c[k]) is not int or c[k] < 1 for k in ("start_s", "duration_s")) for c in controls):
        raise ValueError("invalid pilot control configuration")
    numbers = [*e["per_session"], *e["duration_s"], e["first_s"], e["min_gap_s"], e["tail_s"], e["grace_s"]]
    if any(type(v) is not int or v < 1 for v in numbers) or e["per_session"][0] > e["per_session"][1] \
            or e["duration_s"][0] > e["duration_s"][1] or e["grace_s"] >= e["min_gap_s"]:
        raise ValueError("invalid event configuration")
    longest = e["first_s"] + e["per_session"][1] * e["duration_s"][1] + (e["per_session"][1] - 1) * e["min_gap_s"]
    if longest + e["tail_s"] > p["cycles"] * p["interval_s"]:
        raise ValueError("event schedule does not fit the session")
    check_schedule(p, pilot_events(p), p["pilot_cycles"])


CONTROL_CLASS = "pozitivna_kontrola"


def pilot_events(p):
    """Pilot schedule: the protocol's pilot events and its positive controls, by start time.

    A positive control (lab/udalosti.py CONTROLS) runs only in the pilot, never in a
    corpus or event session, and carries the class 'pozitivna_kontrola'.
    """
    e = p["events"]
    merged = [dict(x, **{"class": e["classes"][x["type"]]}) for x in e["pilot"]]
    merged += [dict(x, **{"class": CONTROL_CLASS}) for x in e.get("pilot_controls", [])]
    return sorted(merged, key=lambda x: x["start_s"])


def check_schedule(p, events, cycles):
    e, end = p["events"], 0
    allowed = set(e["classes"]) | {c["type"] for c in e.get("pilot_controls", [])}
    for event in sorted(events, key=lambda x: x["start_s"]):
        if event["type"] not in allowed or event["start_s"] < max(e["first_s"], end + e["min_gap_s"] * bool(end)):
            raise ValueError("event schedule violates the protocol")
        end = event["start_s"] + event["duration_s"]
    if events and end + e["tail_s"] > cycles * p["interval_s"]:
        raise ValueError("event schedule does not fit the session")


def event_schedule(p, seed, deck):
    """Seeded offsets from the measurement start; types are drawn from the group's deck."""
    e, rng = p["events"], random.Random(seed)
    events, start = [], e["first_s"]
    for _ in range(rng.randint(*e["per_session"])):
        kind = deck.pop(0)
        duration = rng.randrange(e["duration_s"][0], e["duration_s"][1] + 1, 30)
        events.append({"type": kind, "class": e["classes"][kind], "start_s": start, "duration_s": duration})
        start += duration + e["min_gap_s"]
    # Slack (the longest schedule fits) moves the whole block by a seeded offset.
    slack = p["cycles"] * p["interval_s"] - e["tail_s"] - (start - e["min_gap_s"])
    shift = rng.randrange(0, slack // 30 + 1) * 30
    return [dict(event, start_s=event["start_s"] + shift) for event in events]


def plan(p):
    if p.get("schema") == protocol_v5.SCHEMA:
        return protocol_v5.plan(p, mode="campaign")  # The v5 schedule (balanced blocks, streams, events, controls).
    result = []
    names = [row["name"] for row in vms(p)]
    # Each role/repetition is a separate boot group. Adjacent chunks of a
    # running VM cannot become independent train/calibration/test sessions.
    for index, (role, count) in enumerate(p["roles"].items()):
        for repetition in range(count):
            # A group is one boot of one VM. Groups of a role rotate over the VMs and the
            # rotation shifts with every round and role (a b | b a | a b ...), so each role
            # has groups on every VM and neither odd nor even group numbers share one VM.
            # Each VM takes its own groups in this (role) order.
            vm = names[(repetition + repetition // len(names) + index) % len(names)]
            scenarios = list(p["scenarios"])
            seed = int.from_bytes(hashlib.sha256(f"{role}/{repetition}".encode()).digest()[:4], "big")
            random.Random(seed).shuffle(scenarios)
            deck = []  # Every event type before any repeats, within each group.
            for scenario in scenarios:
                session = {"role": role, "group": f"{p.get('group_prefix', '')}{role}-{repetition + 1}",
                           "scenario": scenario, "seed": seed + len(result), "cycles": p["cycles"]}
                if vm is not None:
                    session["vm"] = vm
                if "events" in p:
                    rng = random.Random(session["seed"])
                    while len(deck) < p["events"]["per_session"][1]:
                        deck.extend(rng.sample(sorted(p["events"]["classes"]), len(p["events"]["classes"])))
                    session["events"] = event_schedule(p, session["seed"], deck)
                result.append(session)
    return {"schema": "hyptcn3/collection-plan/1", "sessions": result,
            **({} if names == [None] else
               {"sessions_per_vm": {name: sum(s["vm"] == name for s in result) for name in names}}),
            "planned_hours": len(result) * p["cycles"] * p["interval_s"] / 3600,
            "note": "Design allocation, not collected data; pilot and overhead runs are separate."}


def user_command(command):
    user = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and user:
        import pwd
        uid = pwd.getpwnam(user).pw_uid
        # LIBVIRT_AUTOSTART=0: a missing session daemon is an error here. An
        # auto-spawned daemon would live (and die) inside the runner's cgroup.
        return ["runuser", "-u", user, "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}", "LIBVIRT_AUTOSTART=0",
                *map(str, command)]
    return list(map(str, command))


def is_measurement(name):
    """Code that captures, checks or archives data (tests and reports excluded), and every file `labctl deploy`
    puts into the guest (lab_files(): the top-level files of lab/, whatever their suffix; finding S7 of B3)."""
    path = Path(name)
    deployed = len(path.parts) == 2 and path.parts[0] == "lab"
    return (path.parts[0] in MEASUREMENT_DIRS and (path.suffix in SOURCE_SUFFIXES or deployed)
            and "tests" not in path.parts and name not in NOT_MEASUREMENT)


def measurement_sources():
    files = [f for d in MEASUREMENT_DIRS for f in (ROOT / d).rglob("*")
             if f.is_file() and is_measurement(str(f.relative_to(ROOT)))]
    return {str(f.relative_to(ROOT)): digest(f) for f in sorted(files)}


def measurement_dirty():
    """Measurement sources that differ from the commit, including new untracked files.

    Unlike commit_dirty (whole worktree), notes or reports written during a
    capture or audit do not make its provenance unusable.
    """
    entries = subprocess.check_output(["git", "status", "--porcelain=v1", "-z", "--untracked-files=all",
                                       "--", *MEASUREMENT_DIRS], cwd=ROOT).split(b"\0")
    names, i = [], 0
    while i < len(entries) and entries[i]:
        names.append(entries[i][3:].decode())
        if set(entries[i][:2]) & set(b"RC"):  # A rename/copy is followed by its source path.
            i += 1
            names.append(entries[i].decode())
        i += 1
    return sorted({name for name in names if is_measurement(name)})


def storage_identity(path):
    """Filesystem holding a working directory; device names (sdX) may change at boot."""
    doc = json.loads(subprocess.check_output(["findmnt", "-J", "-T", str(path), "-o", "TARGET,FSROOT,FSTYPE,UUID"],
                                             text=True, timeout=10))
    return doc["filesystems"][0]


def lab_json(p, *args, timeout=600):
    """labctl as the VM owner (qemu:///session); its reply is one JSON document."""
    command = [sys.executable, ROOT / "scripts/labctl.py", *labctl_args(p), *args]
    return json.loads(subprocess.check_output(user_command(command), cwd=ROOT, text=True, timeout=timeout))


@contextmanager
def collection_lock(base, domain=None):
    """A campaign passes the same open lock to its capture child only.

    Without a domain (single-VM protocol) the lock is exclusive for the whole
    host, as before. A VM of a multi-VM protocol holds .lock shared - a single-VM
    run or the detector (both exclusive) still excludes it and is excluded by it -
    and its own .lock-<domain> exclusively, so only the same domain is refused.
    """
    base.mkdir(parents=True, exist_ok=True)
    path = base / (".lock" if domain is None else ".lock-" + domain)
    shared = None
    if domain is not None:
        shared = os.open(base / ".lock", os.O_CREAT | os.O_RDWR, 0o644)
    inherited = os.environ.get("HYPTCN_COLLECTION_LOCK_FD")
    try:
        if shared is not None:
            fcntl.flock(shared, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fd = os.dup(int(inherited)) if inherited else os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            stat, expected = os.fstat(fd), path.stat() if path.exists() else None
            if expected is None or (stat.st_dev, stat.st_ino) != (expected.st_dev, expected.st_ino):
                raise ValueError("inherited collection lock refers to another file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield fd
        finally:
            os.close(fd)
    finally:
        if shared is not None:
            os.close(shared)


def session_records(root):
    """(path, start record) of every session under a collections directory.

    Covers the flat layout (<session>) and the multi-VM one (<campaign>/<vm>/<session>).
    Another VM's runner may be writing or retiring a session at this moment.
    """
    for pattern in ("*/session.json", "*/*/*/session.json"):
        for path in sorted(Path(root).glob(pattern)):
            for attempt in range(5):
                try:
                    yield path, json.loads(path.read_text())
                    break
                except FileNotFoundError:
                    break  # Renamed to a numbered attempt meanwhile; that name is not in this listing.
                except json.JSONDecodeError:
                    if attempt == 4:
                        raise
                    time.sleep(.2)


LAB_DEPLOYED = "/opt/hyptcn-lab/"  # labctl deploy unpacks every top-level file of lab/ here.
LAB_INSTALLED = {"/etc/nginx/conf.d/hyptcn-lab.conf": "lab/nginx.conf",  # lab/install.sh installs them once more.
                 "/etc/nginx/nginx.conf": "lab/hyptcn-lab-nginx-main.conf",  # Since package B19 (Q93).
                 "/etc/systemd/system/hyptcn-lab@.service": "lab/hyptcn-lab@.service"}


def lab_files():
    """Every top-level file of lab/: the set `labctl deploy` puts into the guest."""
    return [f for f in sorted((ROOT / "lab").iterdir()) if f.is_file()]


def lab_sha256():
    """{lab/<name>: SHA-256} of the deployed set (session.json lab_sha256)."""
    return {f"lab/{f.name}": digest(f) for f in lab_files()}


def deployed_paths(names):
    """Guest path -> lab/ source of every file a deployment of the lab/ files `names` leaves in the guest."""
    paths = {LAB_DEPLOYED + Path(name).name: name for name in sorted(names)}
    paths.update(LAB_INSTALLED)
    return paths


def guest_mismatch(identity, lab):
    """Deployed guest paths whose hash in identity["stack_manifest"] differs from lab/ (`lab` as lab_sha256 gives
    it) or is missing there; [] when the guest runs exactly the lab/ files of this commit."""
    seen = {}
    manifest = identity.get("stack_manifest") if type(identity) is dict else None
    for line in manifest if type(manifest) is list else []:
        match = re.fullmatch(r"([0-9a-f]{64})  (/\S+)", line) if type(line) is str else None
        if match:  # A sha256sum line; the package and timer lines of the manifest are not files.
            seen[match[2]] = match[1]
    lab = lab if type(lab) is dict else {}
    return sorted(path for path, source in deployed_paths(lab).items() if seen.get(path) != lab.get(source))


def guest_identity(p):
    paths = list(deployed_paths(f"lab/{f.name}" for f in lab_files()))
    identity_command = (
        "uname -r; cat /proc/sys/kernel/random/boot_id; cat /etc/machine-id; "
        # Every deployed file of lab/ and the three installed copies (guest_mismatch compares them with lab/).
        f"sha256sum {' '.join(map(shlex.quote, paths))} && "
        "dpkg-query -W nginx postgresql python3 python3-psycopg2 && "
        # Active (waiting) timers can start unplanned work; lab/install.sh leaves none.
        "echo \"timers: $(systemctl list-units --type=timer --state=active --no-legend --plain"
        " | awk '{print $1}' | sort | tr '\\n' ' ')\"")
    command = [sys.executable, ROOT / "scripts/labctl.py", "exec", *labctl_args(p),
               "--guest-command", identity_command]
    lines = subprocess.check_output(user_command(command), cwd=ROOT, text=True, timeout=150).strip().splitlines()
    # Three identity lines, one line per hashed file, four packages and the timers.
    if len(lines) < 3 + len(paths) + 5 or not lines[-1].startswith("timers:"):
        raise ValueError("cannot establish guest identity")
    return {**dict(zip(("kernel", "boot_id", "machine_id"), lines[:3])),
            "stack_sha256": hashlib.sha256("\n".join(lines[3:]).encode()).hexdigest(),
            "stack_manifest": lines[3:]}


class Interrupts:
    """The first SIGINT/SIGTERM/SIGHUP interrupts the run once; later ones are only recorded.

    Repeated signals (systemd plus a forwarding parent, or an impatient
    operator) must not cut the cleanup that writes the truthful end record.
    """

    def __init__(self):
        self.received, self.armed = [], True
        # SIGHUP (closed SSH terminal) also ends in an orderly, recorded stop.
        self.previous = {s: signal.signal(s, self.handle) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}

    def handle(self, signum, _frame):
        self.received.append({"signal": signum, "unix": time.time()})
        if self.armed:
            self.armed = False
            raise InterruptedError(f"interrupted by signal {signum}")

    def disarm(self):
        self.armed = False

    def restore(self):
        for sig, handler in self.previous.items():
            signal.signal(sig, handler)


def _child_setup():
    """New session plus SIGTERM if the runner itself dies (even by SIGKILL)."""
    os.setsid()
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG


def start_child(command, log, env=None):
    with open(log, "x") as stream:
        return subprocess.Popen(list(map(str, command)), cwd=ROOT, env=env, stdout=stream,
                                stderr=subprocess.STDOUT, preexec_fn=_child_setup)


def stop_child(process, grace, *, first=signal.SIGTERM):
    """Signal the child's own process group, wait, escalate; report what happened."""
    if process is None:
        return None
    if process.poll() is not None:
        return {"pid": process.pid, "rc": process.returncode, "stopped_by": "exited"}
    result = {"pid": process.pid, "stopped_by": signal.Signals(first).name}
    try:
        os.killpg(process.pid, first)
        process.wait(timeout=grace)
    except ProcessLookupError:
        process.wait()
    except subprocess.TimeoutExpired:
        result["stopped_by"] = "SIGKILL after %ss" % grace
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
    result["rc"] = process.returncode
    return result


def is_generator(argv):
    """A process executing host_traffic.py, not one that merely mentions it in an argument."""
    if not argv:
        return False
    target = argv[0]
    if Path(argv[0].decode(errors="replace")).name.startswith("python"):
        target = next((arg for arg in argv[1:] if not arg.startswith(b"-")), b"")
    return Path(target.decode(errors="replace")).name == "host_traffic.py"


def option(argv, name):
    """Value of '--name value' or '--name=value' in a command line, else None."""
    for i, arg in enumerate(argv):
        if arg == name and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(name + b"="):
            return arg[len(name) + 1:]
    return None


def is_collector(argv, domain):
    """A vmicollect process reading the RAM of this domain."""
    return (bool(argv) and Path(argv[0].decode(errors="replace")).name == "vmicollect"
            and f"vm.domain={domain}".encode() in argv)


def processes():
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            yield int(proc.name), [arg for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
        except OSError:
            continue


def generators(exclude=(), target=None):
    """Host generator processes not started by this session.

    With a target (VM of a multi-VM protocol) only generators aimed at that
    VM count; another VM's session runs its own generator at the same time.
    """
    return [pid for pid, argv in processes() if is_generator(argv) and pid not in exclude
            and (target is None or option(argv, b"--target") == target.encode())]


def collectors(domain):
    return [pid for pid, argv in processes() if is_collector(argv, domain)]


def foreign_traffic(p, exclude=()):
    return generators(exclude, p["target"] if p.get("vm") else None)


def other_vms(p):
    """Cheap /proc view of the protocol's other VMs: is each running, collected or loaded right now."""
    return [{"vm": row["name"], "domain": row["domain"], "qemu": qemu_process(row["domain"]),
             "collectors": collectors(row["domain"]), "generators": generators(target=row["target"])}
            for row in vms(p) if row["name"] != p.get("vm")]


def monitor_matches(p):
    """host_monitor process labels. The session's own VM keeps the original labels; the other
    VMs of the protocol are recorded as label@vm. Host-wide CPU, memory, swap and disk
    counters are part of every monitor record."""
    if not p.get("vm"):
        return [f"qemu=guest={p['domain']},", "vmicollect=vmicollect/build/vmicollect",
                "traffic=host_traffic.py", "passt=^passt ", "monitor=host_monitor.py"]
    matches = ["monitor=host_monitor.py"]
    for row in vms(p):
        suffix = "" if row["name"] == p["vm"] else "@" + row["name"]
        domain, target = re.escape(row["domain"]), re.escape(row["target"])
        matches += [f"qemu{suffix}=guest={domain},",
                    f"vmicollect{suffix}=vmicollect/build/vmicollect .*vm\\.domain={domain}( |$)",
                    f"traffic{suffix}=host_traffic\\.py .*--target[ =]{target}( |$)",
                    # libvirt names the passt socket after the domain; the forwarded port is the fallback.
                    f"passt{suffix}=^passt .*(-{domain}-net[0-9]+\\.socket|/{row['port']}:)"]
    return matches


def qemu_process(domain):
    """Identity of the running QEMU process; changes when the VM is restarted or restored."""
    marker = f"guest={domain},".encode()
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            argv = (proc / "cmdline").read_bytes()
            stat = (proc / "stat").read_text()
        except OSError:
            continue
        if argv.startswith(b"/usr/bin/qemu-system") and marker in argv:
            return {"pid": int(proc.name), "start_ticks": int(stat.rsplit(")", 1)[1].split()[19]),
                    "host_boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    return None


def qemu_swap_kb(pid):
    try:
        return int(re.search(r"^VmSwap:\s+(\d+) kB$", Path(f"/proc/{pid}/status").read_text(), re.M)[1])
    except (OSError, TypeError):
        return None


def qemu_swap_max(pid, proc=Path("/proc"), cgroups=Path("/sys/fs/cgroup")):
    """Text of memory.swap.max of the process's cgroup v2 ("0" forbids swap), None when unreadable.

    Reading only: the VM start sets it (package B5); campaigns v4 and v4c lost slots to a swapped QEMU.
    """
    try:
        for line in (Path(proc) / str(pid) / "cgroup").read_text().splitlines():
            hierarchy, _, path = line.split(":", 2)
            if hierarchy == "0":  # The unified (v2) hierarchy.
                return (Path(cgroups) / path.lstrip("/") / "memory.swap.max").read_text().strip()
    except (OSError, ValueError):
        pass
    return None


def host_memory(qemu):
    """Swap policy and swapped-out QEMU memory. A full snapshot reads all guest RAM.

    2026-10-21: with vm.swappiness=60 and swap on the system HDD, 322 MiB of QEMU
    memory were swapped out before a pilot; its first full snapshot then read
    925 MiB in 7.3 s (period 5 s) and dropped a sampling slot.
    """
    return {"vm_swappiness": int(Path("/proc/sys/vm/swappiness").read_text()),
            "qemu_swap_kb": qemu_swap_kb(qemu["pid"]) if qemu else None,
            "qemu_swap_max": qemu_swap_max(qemu["pid"]) if qemu else None}


def swapped_ranges(smaps):
    """Address ranges of mappings that have swapped-out pages, from /proc/PID/smaps."""
    ranges, current = [], None
    for line in smaps.splitlines():
        head = re.match(r"([0-9a-f]+)-([0-9a-f]+) ", line)
        if head:
            current = (int(head[1], 16), int(head[2], 16))
        elif line.startswith("Swap:") and current and int(line.split()[1]) > 0:
            ranges.append(current)
    return ranges


def prefault_swapped(pid, chunk=8 << 20):
    """Read swapped-out QEMU memory back in before the measured phase (root; read-only)."""
    before, started = qemu_swap_kb(pid), time.monotonic()
    if before:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            for start, end in swapped_ranges(Path(f"/proc/{pid}/smaps").read_text()):
                for offset in range(start, end, chunk):
                    try:
                        mem.seek(offset)
                        mem.read(min(chunk, end - offset))
                    except OSError:
                        pass  # An unreadable range stays as it is; the audit sees any stall.
    return {"swap_kb_before": before, "swap_kb_after": qemu_swap_kb(pid),
            "seconds": round(time.monotonic() - started, 3)}


def qemu_guest_bytes(pid):
    """Guest RAM size from the QEMU command line ('-m size=2097152k' as libvirt writes it, or MiB)."""
    argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    value = argv[argv.index(b"-m") + 1].decode() if b"-m" in argv else ""
    m = re.fullmatch(r"(?:size=)?(\d+)([kKmMgG]?)(?:,.*)?", value)
    if not m:
        raise ValueError(f"cannot read the guest RAM size of QEMU {pid}")
    return int(m[1]) << {"k": 10, "": 20, "m": 20, "g": 30}[m[2].lower()]


TASKS_WALK_NODE_BYTES = 40  # sizeof(vmic_tw_node_t), vmicollect/src/tasks_walk.h
TASKS_WALK_JOBS_MAX = 1024  # JOBS_MAX of vmicollect/src/output.c: every queue slot holds its walk's nodes


def collector_memory(pid, walk=False):
    """The collector locks its queue memory (output.mlock): pool for a full snapshot of every guest
    page plus 512 MiB, descriptors, the guest RAM QEMU may still take and a 2 GiB reserve
    (vmicollect collector.c check_memory). Checked here before the measured phase as well, so a
    shortfall ends the attempt before measurement (the campaign retries it) and not at collector start.
    With the walk of TASKS_WALK_RULE (`walk`) every queue slot also holds TASKS_WALK_LIMIT nodes, counted at
    the largest queue (finding of the twelfth G0 verification: the fixed 64 MiB fell short)."""
    guest = qemu_guest_bytes(pid)
    resident = int(re.search(r"^RssAnon:\s+(\d+) kB$", Path(f"/proc/{pid}/status").read_text(), re.M)[1]) << 10
    chunk = (1 << 20) - 8
    pool = -(-(guest // 4096) * 4104 // chunk) * (1 << 20) + (512 << 20)
    nodes = TASKS_WALK_JOBS_MAX * TASKS_WALK_LIMIT * TASKS_WALK_NODE_BYTES if walk else 0
    need = pool + (64 << 20) + nodes + max(0, guest - resident) + (2 << 30)
    meminfo = Path("/proc/meminfo").read_text()
    available = int(re.search(r"^MemAvailable:\s+(\d+) kB$", meminfo, re.M)[1]) << 10
    return {"guest_bytes": guest, "qemu_rss_anon_bytes": resident, "pool_bytes": pool,
            "need_bytes": need, "available_bytes": available, "ok": available >= need}


def file_record(path):
    with path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    record = {"size": path.stat().st_size, "sha256": sha}
    if path.suffix in (".jsonl", ".log"):
        # Package B18 (Q87): the lines counted in chunks, never read whole (a request log of eshop_high holds about
        # 700 MB), as the log audit's check of the manifest counts them (scripts/collection_logs.py line_count).
        lines, size, ends = line_count(path)
        record["lines"] = lines
        record["terminated"] = not size or ends
    return record


def write_logs_manifest(out):
    """Hash evidence plus collector log/status; RAM hashes live in sidecars."""
    files = {}
    for path in sorted(out.rglob("*")):
        name = path.relative_to(out).as_posix()
        if (path.is_file() and not path.is_symlink()
                and (not name.startswith("raw/") or name in ("raw/collect.log", "raw/capture.json"))
                and name not in ("session.json", "end.json", "logs_manifest.json")
                and not re.fullmatch(r"(campaign_)?audit_.*", name)):
            files[name] = file_record(path)
    doc = {"schema": "hyptcn3/session-logs/1", "date": datetime.now(timezone.utc).isoformat(), "files": files}
    write_json(out / "logs_manifest.json", doc)
    return digest(out / "logs_manifest.json")


def wait_healthy(target, timeout=30):
    """Poll /healthz until 200: a forward clock step briefly makes the worker heartbeat stale."""
    deadline = time.monotonic() + timeout
    run_id = "health" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    attempt = 0
    while True:
        attempt += 1
        request = urllib.request.Request(target + "/healthz", headers={"X-Request-ID": f"{run_id}-{attempt:04d}"})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                if reply.status == 200:
                    return attempt
        except OSError:  # Includes HTTP errors such as 503 "worker stale".
            pass
        if time.monotonic() >= deadline:
            raise ValueError("lab stack not healthy before the preflight check")
        time.sleep(1)


def smoke_rids(path):
    return {c["rid"]: c["status"] for c in json.loads(Path(path).read_text())["values"]["checks"]}


def nginx_lines(path):
    with gzip.open(path, "rt") as stream:
        for line in stream:
            yield json.loads(line)


# The load model of the generator's v5 profiles, as its log headers state it (design B5b 1.4).
V5_LOAD_MODEL = ("open loop: user sessions arrive as a non-homogeneous Poisson process with intensity rate x "
                 "envelope(t), at most max_concurrent in progress")
V5_NO_PILOT = "protocol schema 3 has no pilot"
DIAGNOSTIC_EVENT_KEYS = ("type", "start_s", "duration_s")  # One event of --events (design B5b section 4).
# One control of --controls (protocol v6 only, diagnostic_controls): the plan's item of test_controls without its class
# and phases, which follow from the kind and the times.
DIAGNOSTIC_CONTROL_KEYS = ("kind", "polarity", "dose", "start_s", "duration_s")
# --mode and --attempt of `run` (package B9): required for a session of a planned role under schema 3, refused for a
# diagnostic run and under schemas 1 and 2.
ATTEMPTS = "1 for the planned session, 2 or later for a replacement (protocol_v5.replacement)"
PLANNED_ONLY = " is only allowed for a session of a planned role under protocol schema 3"
# The readiness records a session of a planned role needs, by the mode of its plan (skeleton B9 row "stupne",
# proposal 10.4): the stage given to gates.require, which checks every stage before it; the last stage checked; and
# the words the refusal names the session with.
SESSION_GATES = {"campaign": ("G5", "G4", "a session of a planned role"),
                 "rehearsal": ("G3a", "G2", "a session of the rehearsal")}


def traffic_purposes():
    """The purposes of the plan's random streams that drive the traffic generator (protocol_v5.PURPOSES): traffic,
    the envelope draw and the session's seed, and the session-level purposes traffic_<name> (design B5b 1.2:
    arrivals, choices in a user session and sizes each have their own stream)."""
    return tuple(name for name, unit in protocol_v5.PURPOSES.items()
                 if unit == "session" and (name == "traffic" or name.startswith("traffic_")))


def diagnostic_seeds(p, a):
    """The traffic streams of a diagnostic run, which has no planned session: --seed is its traffic seed (a planned
    session's seed is its traffic stream as well), and every further traffic purpose is drawn by the plan's rule
    (protocol_v5.seed) from the protocol name, the group "diagnostic/<--group>", the session --seed and attempt 1,
    so that no stream of the plan has it (the executor's rule, judgment; design B5b section 4 leaves it open)."""
    return {purpose: a.seed if purpose == "traffic" else
            protocol_v5.seed(p["name"], purpose, "diagnostic/" + str(a.group), a.seed, 1)
            for purpose in traffic_purposes()}


def diagnostic_events(p, text, cycles):
    """The events of a diagnostic run under schema 3: --events, a JSON list of {type, start_s, duration_s} in time
    order, or none when `text` is None.

    Each event is checked against the protocol's events section as the plan draws its own: a type of events.types,
    a count of per_session, a duration within duration_s, a start at first_s or later and min_gap_s after the end
    of the event before it, no start inside the guard of a full snapshot (full_snapshot_guard), and tail_s after
    the last end within the session of `cycles` rows. Times are taken on the plan's grid of 1 ms. Returns the events
    as the plan states them (type, class, start_s, duration_s, start_phase_s, stop_phase_s); ValueError
    "invalid --events: <the rule>" otherwise.
    """
    if text is None:
        return []

    def bad(rule):
        raise ValueError("invalid --events: " + rule)
    try:
        items = json.loads(text)
    except ValueError:
        bad("not JSON")
    if type(items) is not list or any(type(x) is not dict or set(x) != set(DIAGNOSTIC_EVENT_KEYS) for x in items):
        bad("not a JSON list of {type, start_s, duration_s}")
    e, ms = p["events"], protocol_v5._ms
    if len(items) not in e["per_session"]:
        bad(f"{len(items)} events, the protocol allows {json.dumps(e['per_session'])}")
    guards = protocol_v5.guards(dict(p, cycles=cycles))
    events, end = [], None
    for item in items:
        kind, start, duration = item["type"], item["start_s"], item["duration_s"]
        if type(kind) is not str or kind not in e["types"]:
            bad(f"unknown event type {kind}")
        if not all(type(v) in (int, float) and math.isfinite(v) for v in (start, duration)):
            bad(f"{kind}: start_s and duration_s are seconds")
        if not e["duration_s"][0] <= duration <= e["duration_s"][1]:
            bad(f"{kind} lasts {duration:g} s, outside duration_s {json.dumps(e['duration_s'])}")
        if start < e["first_s"]:
            bad(f"{kind} starts at {start:g} s, before first_s {e['first_s']:g} s")
        if end is not None and ms(start) < end + ms(e["min_gap_s"]):
            bad(f"{kind} starts less than min_gap_s {e['min_gap_s']:g} s after the event before it ends")
        guard = next((t for t, low, high in guards if low <= ms(start) < high), None)
        if guard is not None:
            bad(f"{kind} starts at {start:g} s inside the guard of the full snapshot at {guard / 1000:g} s")
        end = ms(start) + ms(duration)
        events.append({"type": kind, "class": e["types"][kind], **protocol_v5._timing(p, ms(start), ms(duration))})
    if end is not None and end + ms(e["tail_s"]) > ms(cycles * p["interval_s"]):
        bad(f"the last event ends less than tail_s {e['tail_s']:g} s before the end of the session "
            f"({cycles * p['interval_s']:g} s)")
    return events


def diagnostic_controls(p, text, cycles):
    """The controls of a diagnostic run under protocol v6 (CONTROLS_RUN_RULE of skuska/dummy_v6.py): --controls, a
    JSON list of {kind, polarity, dose, start_s, duration_s} in time order, or None when `text` is None.

    Only a protocol v6 (a v6 section) takes them: v5 runs controls only in a planned session of role test_controls.
    Each control is checked as the plan times the controls of test_controls (protocol_v5._items and _times): exactly
    slots_per_session controls, a kind of controls.kinds at most once, polarity control or negative, the dose null
    for a kind of class A and one of its doses for class B, a duration of at least min_duration_s and within
    controls.duration_s, a start at events.first_s or later and events.min_gap_s after the end of the control before
    it, no start inside the guard of a full snapshot (full_snapshot_guard), events.tail_s after the last end within
    the session of `cycles` rows. Beyond the plan, the horizon of each control (start_s + controls.horizon_s, the
    rows scripts/controls.py and features/qualification.py read as its own) ends before the next control starts and
    within the session; the plan's numbers keep it so (min_gap_s above horizon_s), here it is checked. Times are
    taken on the plan's grid of 1 ms. Returns the controls as the plan states them (kind, polarity, class, dose,
    start_s, duration_s, start_phase_s, stop_phase_s); ValueError "invalid --controls: <the rule>" otherwise.
    """
    if text is None:
        return None

    def bad(rule):
        raise ValueError("invalid --controls: " + rule)
    if not audit_v6.is_v6(p):
        bad("only a protocol v6 (a v6 section) takes controls in a diagnostic run; v5 runs them only in a planned "
            f"session of role {protocol_v5.CONTROL_ROLE}")
    try:
        items = json.loads(text)
    except ValueError:
        bad("not JSON")
    if type(items) is not list or any(type(x) is not dict or set(x) != set(DIAGNOSTIC_CONTROL_KEYS) for x in items):
        bad("not a JSON list of {kind, polarity, dose, start_s, duration_s}")
    c, e, ms = p["controls"], p["events"], protocol_v5._ms
    if len(items) != c["slots_per_session"]:
        bad(f"{len(items)} controls, the protocol has {c['slots_per_session']} slots per session")
    guards = protocol_v5.guards(dict(p, cycles=cycles))
    length = ms(cycles * p["interval_s"])
    controls, end, horizon, seen = [], None, None, set()
    for item in items:
        kind, polarity, dose = item["kind"], item["polarity"], item["dose"]
        start, duration = item["start_s"], item["duration_s"]
        if type(kind) is not str or kind not in c["kinds"]:
            bad(f"unknown control kind {kind}")
        if kind in seen:
            bad(f"{kind} twice in one session")
        seen.add(kind)
        if type(polarity) is not str or polarity not in protocol_v5.CONTROL_RECORD_CLASS:
            bad(f"{kind}: polarity {polarity}, not one of {', '.join(protocol_v5.CONTROL_RECORD_CLASS)}")
        k = c["kinds"][kind]
        if k["class"] == "A" and dose is not None:
            bad(f"{kind} is of class A and has no dose (null), not {dose}")
        if k["class"] == "B" and (type(dose) is not int or dose not in k["doses"]):
            bad(f"{kind} is of class B: its dose is one of {json.dumps(k['doses'])}, not {dose}")
        if not all(type(v) in (int, float) and math.isfinite(v) for v in (start, duration)):
            bad(f"{kind}: start_s and duration_s are seconds")
        if duration < c["min_duration_s"]:
            bad(f"{kind} lasts {duration:g} s, under min_duration_s {c['min_duration_s']:g} s")
        if not c["duration_s"][0] <= duration <= c["duration_s"][1]:
            bad(f"{kind} lasts {duration:g} s, outside duration_s {json.dumps(c['duration_s'])}")
        if start < e["first_s"]:
            bad(f"{kind} starts at {start:g} s, before first_s {e['first_s']:g} s")
        if end is not None and ms(start) < end + ms(e["min_gap_s"]):
            bad(f"{kind} starts less than min_gap_s {e['min_gap_s']:g} s after the control before it ends")
        if horizon is not None and ms(start) < horizon:
            bad(f"{kind} starts at {start:g} s, inside the horizon_s {c['horizon_s']:g} s of the control before it")
        guard = next((t for t, low, high in guards if low <= ms(start) < high), None)
        if guard is not None:
            bad(f"{kind} starts at {start:g} s inside the guard of the full snapshot at {guard / 1000:g} s")
        end, horizon = ms(start) + ms(duration), ms(start) + ms(c["horizon_s"])
        if horizon > length:
            bad(f"the horizon_s {c['horizon_s']:g} s of {kind} ends after the session ({length / 1000:g} s)")
        controls.append({"kind": kind, "polarity": polarity, "class": k["class"], "dose": dose,
                         **protocol_v5._timing(p, ms(start), ms(duration))})
    if end is not None and end + ms(e["tail_s"]) > length:
        bad(f"the last control ends less than tail_s {e['tail_s']:g} s before the end of the session "
            f"({length / 1000:g} s)")
    return controls


def v5_run(a, p):
    """What a session of a schema-3 protocol runs (design B5b section 4): v5_arguments(), then for a session of a
    planned role v5_planned().

    v5 has no pilot, so --role pilot ends with a named reason: a trial session runs as --role diagnostic. A scenario
    of schema 3 is {profile, intensity, rate}. A session of a planned role names its plan and its attempt (package
    B9, both required, no default): --mode campaign|rehearsal and --attempt N. It runs at the protocol's rate
    (refused while it is null, until G2) with the seeds and events of attempt N of its planned session: the planned
    session of protocol_v5.plan(p, mode), found by role, group, scenario, cycles and VM, is attempt 1, and attempt
    N >= 2 is protocol_v5.replacement of it; --seed must be that attempt's seed. The readiness records the mode needs
    must be valid instead of an accepted pilot (SESSION_GATES: G0 to G4 for the campaign, G0 to G2 for the
    rehearsal), and --rate, --events, --controls, --cycles and --pilot-report are refused. A diagnostic run takes the
    protocol's rate or, where it is null, --rate (exactly one of them), its events from --events (diagnostic_events)
    or under protocol v6 its controls from --controls (diagnostic_controls, never both) or neither, its length from --cycles or pilot_cycles as before and its seeds from --seed (diagnostic_seeds); it refuses
    --mode and --attempt (it has no planned session), is written under data/diagnostics and never becomes corpus.

    Returns {"cycles", "events", "traffic"}: the session's length, its events as session.json records them, and the
    traffic block of session.json, from which traffic_command() makes the generator's command line (design B5b
    1.3); dur_s, the span of the generator's envelope, is the planned run: warmup_s and cycles intervals. A session
    of role test_controls, and a diagnostic run with --controls, has "controls" too: its planned controls as
    session.json records them (package B8). A session of a planned role has "plan_mode" and "attempt" too, which session.json records (package B9).
    """
    run = v5_arguments(a, p)
    return run if a.role == "diagnostic" else v5_planned(a, p)


def _v5_traffic(a, p, rate, source, seeds, cycles):
    """The traffic block of session.json under schema 3 (v5_run)."""
    s = p["scenarios"][a.scenario]
    return {"generator": "scripts/host_traffic.py", "load_model": V5_LOAD_MODEL, "profile": s["profile"],
            "scenario": a.scenario, "intensity": s["intensity"], "rate": rate, "rate_source": source, "seeds": seeds,
            "target": p["target"], "dur_s": p["warmup_s"] + cycles * p["interval_s"], "warmup_s": p["warmup_s"],
            "summary_interval_s": 5, "initial_phase": "warmup"}


def v5_arguments(a, p):
    """The part of v5_run that the command line and the protocol decide alone; run_session asks it right after the
    self-test and root, before it touches anything. The whole of v5_run for a diagnostic run, None for a session of
    a planned role (v5_planned follows after the guest checks, where the plan was always read)."""
    if a.role == "pilot":
        raise ValueError(V5_NO_PILOT + ": a trial session runs as --role diagnostic")
    if a.scenario not in p["scenarios"]:
        raise ValueError("unknown benign scenario")
    if getattr(a, "pilot_report", None):
        raise ValueError(V5_NO_PILOT + ": --pilot-report is not read")
    rate, given = p["scenarios"][a.scenario]["rate"], getattr(a, "rate", None)
    mode, attempt = getattr(a, "mode", None), getattr(a, "attempt", None)
    if a.role != "diagnostic":
        for value, flag in ((given, "--rate"), (getattr(a, "events", None), "--events"),
                            (getattr(a, "controls", None), "--controls"), (getattr(a, "cycles", None), "--cycles")):
            if value is not None:
                raise ValueError(flag + " is only allowed for diagnostic runs")
        # Package B9: the plan and the attempt of the session, both named on the command line (no default).
        for value, flag, what in ((mode, "--mode", "campaign or rehearsal, the plan the session belongs to"),
                                  (attempt, "--attempt", ATTEMPTS)):
            if value is None:
                raise ValueError(f"a session of a planned role needs {flag} ({what})")
        if mode not in protocol_v5.MODES:
            raise ValueError("invalid --mode: " + " or ".join(protocol_v5.MODES))
        if type(attempt) is not int or attempt < 1:
            raise ValueError("invalid --attempt: " + ATTEMPTS)
        return None
    for value, flag in ((mode, "--mode"), (attempt, "--attempt")):
        if value is not None:
            raise ValueError(flag + PLANNED_ONLY)
    if rate is None and given is None:
        raise ValueError(f"scenario {a.scenario} has no rate (null until G2): a diagnostic run passes --rate")
    if rate is not None and given is not None:
        raise ValueError(f"scenario {a.scenario} has the rate {rate:g} in the protocol: --rate is refused")
    if given is not None and not (type(given) in (int, float) and math.isfinite(given) and given > 0):
        raise ValueError("invalid --rate: user sessions per second at envelope level 1, a finite number above 0")
    cycles = getattr(a, "cycles", None) or p["pilot_cycles"]
    if type(cycles) is not int or cycles < 1:
        raise ValueError("invalid --cycles: a positive number of snapshots")
    if getattr(a, "events", None) is not None and getattr(a, "controls", None) is not None:
        # CONTROLS_RUN_RULE (skuska/dummy_v6.py): a run of controls holds no events, as a session of test_controls.
        raise ValueError("--controls and --events exclude each other: a run of controls holds no events")
    events = diagnostic_events(p, getattr(a, "events", None), cycles)
    controls = diagnostic_controls(p, getattr(a, "controls", None), cycles)
    traffic = _v5_traffic(a, p, given if rate is None else rate, "command line" if rate is None else "protocol",
                          diagnostic_seeds(p, a), cycles)
    return {"cycles": cycles, "events": events, **({"controls": controls} if controls is not None else {}),
            "traffic": traffic}


def v5_planned(a, p):
    """The part of v5_run for a session of a planned role: the protocol's rate, the seeds and events of attempt
    --attempt of its planned session in the plan of --mode (a session of test_controls: its controls as well,
    package B8), and the readiness records that mode needs (SESSION_GATES).

    Attempt 1 is the planned session itself, attempt N >= 2 protocol_v5.replacement of it (package B9: the same VM,
    role, group, position, scenario and types or kinds, new times and traffic seeds); the same checks hold for both:
    --seed is the attempt's seed, the attempt has a seed for every traffic purpose, and its events and controls are
    taken as it states them."""
    rate = p["scenarios"][a.scenario]["rate"]
    if rate is None:
        raise ValueError(f"scenario {a.scenario} has no rate (null until G2): a session of a planned role runs at the "
                         "protocol's rate")
    cycles, mode, attempt = p["cycles"], a.mode, a.attempt
    assignment = {"role": a.role, "group": a.group, "scenario": a.scenario, "cycles": cycles,
                  **({"vm": p["vm"]} if p.get("vm") else {})}
    planned = [x for x in protocol_v5.plan(p, mode=mode)["sessions"]
               if {k: x.get(k) for k in assignment} == assignment]
    session = None
    if planned:
        session = planned[0] if attempt == 1 else protocol_v5.replacement(p, planned[0], attempt, mode=mode)
    if session is None or session["seed"] != a.seed:
        raise ValueError("assignment/seed not present in frozen collection plan"
                         + ("" if attempt == 1 else f" as attempt {attempt} of a planned session"))
    missing = [purpose for purpose in traffic_purposes() if purpose not in session["seeds"]]
    if missing:
        raise ValueError("planned session has no seed for " + ", ".join(missing))
    seeds = {purpose: session["seeds"][purpose] for purpose in traffic_purposes()}
    from scripts import gates  # Inside the function: gates imports this module.
    stage, last, what = SESSION_GATES[mode]
    try:
        gates.require(gates.ROOT / "data/results", a.protocol, stage)
    except ValueError as error:
        raise ValueError(f"{what} needs valid readiness records up to {last}: " + str(error)) from None
    # A session of test_controls plans controls instead of events (package B8): its occurrences in the order of the
    # plan, the slots the deck left empty out, each as the plan states it (kind, polarity, class, dose and times).
    controls = ({"controls": [x for x in session["controls"] if x.get("kind") is not None]}
                if "controls" in session else {})
    return {"cycles": cycles, "events": session.get("events", []), **controls,
            "traffic": _v5_traffic(a, p, rate, "protocol", seeds, cycles), "plan_mode": mode, "attempt": attempt}


def traffic_command(p, metadata, out):
    """The generator's command line of the session in `out`. Under schema 3 the v5 profile of the traffic block that
    run_session recorded (design B5b 1.3): the session's copy of the protocol, the scenario, the seeds, --rate only
    when the rate comes from the command line, --dur and --warmup-s. Under schemas 1 and 2 the closed-loop lab
    profile with the scenario's workers and shares, as before."""
    generator = [sys.executable, ROOT / "scripts/host_traffic.py"]
    logs = ["--session-id", out.name, "--requests-log", out / "traffic_requests.jsonl",
            "--intervals-log", out / "traffic_intervals.jsonl"]
    if p.get("schema") != protocol_v5.SCHEMA:
        s = p["scenarios"][metadata["scenario"]]
        return [*generator, "--profile", "lab", "--target", p["target"], "--dur", "0", "--seed", str(metadata["seed"]),
                "--vlakien", str(s["workers"]), "--burst", str(s["burst"]), "--catalog-share", str(s["catalog_share"]),
                "--write-share", str(s["write_share"]), *logs, "--summary-interval-s", "5", "--initial-phase",
                "warmup", "--out", out / "traffic.json"]
    t = metadata["traffic"]
    return [*generator, "--profile", t["profile"], "--protocol", out / "protocol.json", "--scenario", t["scenario"],
            "--seeds", json.dumps(t["seeds"], sort_keys=True),
            *(["--rate", str(t["rate"])] if t["rate_source"] == "command line" else []),
            "--target", t["target"], "--dur", str(t["dur_s"]), "--warmup-s", str(t["warmup_s"]), *logs,
            "--summary-interval-s", str(t["summary_interval_s"]), "--initial-phase", t["initial_phase"],
            "--out", out / "traffic.json"]


def warmup_failures(out):
    """What went wrong in the warmup under a v5 profile, read from the request log the generator is still writing
    (complete lines only; design B5b 1.4): a request with an intended_status, a deliberate client error, that got
    another status; any other request that did not succeed; a request record without intended_status. The error
    count of the status file includes the deliberate client errors (skeleton section 2), so the warmup of a
    schema-3 session is judged from this log instead."""
    problems = []
    for line in (out / "traffic_requests.jsonl").read_bytes().split(b"\n")[:-1]:
        try:
            record = json.loads(line)
        except ValueError:
            problems.append("unreadable request log line")
            continue
        if type(record) is not dict or record.get("type") != "request":
            continue
        rid = record.get("rid")
        if "intended_status" not in record:
            problems.append(f"{rid}: no intended_status")
        elif record["intended_status"] is None:
            if record.get("outcome") != "ok":
                problems.append(f"{rid}: {record.get('outcome')} {record.get('status')}")
        elif record.get("status") != record["intended_status"]:
            problems.append(f"{rid}: status {record.get('status')}, intended {record['intended_status']}")
    return problems


def check_warmup(p, out):
    """The generator's status after the warmup (traffic.json in `out`), when the warmup was clean: a successful
    request and no logging error; under schemas 1 and 2 no failed request either, under schema 3 none but the
    deliberate client errors (warmup_failures). ValueError "warmup traffic failed[; <failure>...]" otherwise, with
    the first five failures (the executor's judgment)."""
    metrics = json.loads((out / "traffic.json").read_text())
    schema3 = p.get("schema") == protocol_v5.SCHEMA
    failures = warmup_failures(out) if schema3 else []
    if not metrics["ok"] or not schema3 and metrics["errors"] or metrics.get("logging_error") or failures:
        raise ValueError("warmup traffic failed" + "".join("; " + failure for failure in failures[:5]))
    return metrics


def host_timers():
    """systemctl list-timers --all of the system manager and of the VM owner's user manager, as text lines: the
    host's periodic jobs outside the repository, which scripts/host_periods.json cannot register from source (lead's
    answer to Q4). Recorded at the start of a schema-3 session, never a reason: a command that fails is recorded
    with its exit code or its error. The timeout of 30 s and the 300 characters kept of an error are the executor's
    judgment."""
    out = {}
    for scope, command in (("system", ["systemctl", "list-timers", "--all", "--no-pager"]),
                           ("user", user_command(["systemctl", "--user", "list-timers", "--all", "--no-pager"]))):
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as error:
            out[scope] = {"command": command, "error": f"{type(error).__name__}: {error}"[:300]}
            continue
        out[scope] = {"command": command, "rc": done.returncode, "lines": done.stdout.splitlines(),
                      "stderr": done.stderr.strip()[-300:]}
    return out


def is_dummy(p):
    """True for the protocol of a dummy test (protocol v6, design section 6): "dataset": "none"."""
    return type(p) is dict and p.get("dataset") == protocol_v5.NO_DATASET


def dummy_base(base):
    """True when `base` lies in a directory data/collections/dummy-* (a dummy test's output, never data/results)."""
    base = Path(base).absolute()
    return base.is_relative_to(COLLECTIONS) and base != COLLECTIONS and \
        base.relative_to(COLLECTIONS).parts[0].startswith(DUMMY_PREFIX)


def dummy_selftests(p):
    """Where the audit self-test records of a protocol live: DUMMY_SELFTESTS for a dummy test, else None (the
    default data/results of scripts/audit_selftest.py)."""
    return DUMMY_SELFTESTS if is_dummy(p) else None


def run_session(a, p):
    # No capture without a passed self-test of the audit checks for this code and this protocol file.
    from scripts.audit_selftest import require_selftest
    require_selftest(a.protocol, dummy_selftests(p))
    if os.geteuid() != 0:
        raise ValueError("host eBPF capture needs sudo; plan and audit do not")
    # Protocol v5 (schema 3): what the command line and the protocol decide, before anything is touched; a planned
    # role's rate, plan and readiness records follow where the plan is read (v5_run).
    schema3 = p.get("schema") == protocol_v5.SCHEMA
    v5 = v5_arguments(a, p) if schema3 else None
    if not schema3 and (getattr(a, "rate", None) is not None or getattr(a, "events", None) is not None):
        raise ValueError("--rate and --events are only allowed for diagnostic runs under protocol schema 3")
    if not schema3 and getattr(a, "controls", None) is not None:
        raise ValueError("--controls is only allowed for diagnostic runs under protocol v6")
    for flag in ("mode", "attempt"):
        if not schema3 and getattr(a, flag, None) is not None:
            raise ValueError("--" + flag + PLANNED_ONLY)
    if a.scenario not in p["scenarios"]:
        raise ValueError("unknown benign scenario")
    vm = p.get("vm")
    campaign = getattr(a, "campaign_id", None)
    if vm and campaign is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", campaign):
        raise ValueError("invalid campaign ID")
    base = Path(getattr(a, "collections_dir", None) or COLLECTIONS).absolute()
    diagnostic = a.role == "diagnostic"
    if vm and not diagnostic:
        # One directory per VM: <campaign>/<vm>/<session>; a single-VM protocol keeps <session>.
        base = base / (campaign or STANDALONE) / vm
    if is_dummy(p):
        # A dummy test (protocol v6, "dataset": "none"): diagnostic runs only, under data/collections/dummy-*.
        if not diagnostic or not dummy_base(base):
            raise ValueError("a dummy protocol (\"dataset\": \"none\") takes diagnostic runs under "
                             "data/collections/dummy-* only")
    elif diagnostic != base.is_relative_to(DIAGNOSTICS):
        raise ValueError("diagnostic runs (and only they) must use a directory under data/diagnostics")
    if getattr(a, "cycles", None) and not diagnostic:
        raise ValueError("--cycles is only allowed for diagnostic runs")
    created = [d for d in (base.parent.parent, base.parent, base) if vm and not diagnostic and not d.exists()]
    base.mkdir(parents=True, exist_ok=True)
    if "SUDO_UID" in os.environ:
        for directory in created:  # Like the sessions below them, owned by the operator.
            os.chown(directory, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    with collection_lock(COLLECTIONS, p["domain"] if vm else None):
        before = guest_identity(p)
        lab = lab_sha256()
        mismatch = guest_mismatch(before, lab)
        if mismatch:
            raise ValueError("deployed guest files differ from lab/ in this commit: " + ", ".join(mismatch))
        if getattr(a, "expected_boot_id", None) and before["boot_id"] != a.expected_boot_id:
            raise ValueError("guest boot differs from campaign group")
        qemu = qemu_process(p["domain"])
        if qemu is None:
            raise ValueError("VM process not found")
        # A restore keeps the guest boot ID but starts a new QEMU process.
        if getattr(a, "expected_qemu", None) and qemu != json.loads(a.expected_qemu):
            raise ValueError("VM process differs from campaign group (restart or restore)")
        # Before the session directory exists: swapped QEMU pages stall the reads of a cycle (v4, v4c).
        memory = host_memory(qemu)
        if memory["qemu_swap_max"] != "0":
            raise ValueError("QEMU swap was not disabled before start: memory.swap.max is "
                             + repr(memory["qemu_swap_max"]))
        # memory.swap.max 0 forbids new swap only: a QEMU moved into its cgroup late keeps what was swapped before.
        if type(memory["qemu_swap_kb"]) is not int or memory["qemu_swap_kb"] != 0:
            raise ValueError("QEMU memory was swapped before start: qemu_swap_kb is " + repr(memory["qemu_swap_kb"]))
        attempt = getattr(a, "group_attempt", 1) or 1
        events = pilot_events(p) if a.role == "pilot" and "events" in p else []
        if schema3:
            # The planned events as the plan states them, or those of --events (v5_run); no pilot, no estimate
            # from one (the campaign checks its disk budget, package B9): the reserve min_free_gib stays.
            v5 = v5 if diagnostic else v5_planned(a, p)
            events, needed = v5["events"], 0
        elif a.role not in ("pilot", "diagnostic"):
            assignment = {"role": a.role, "group": a.group, "scenario": a.scenario,
                          "seed": a.seed, "cycles": p["cycles"], **({"vm": vm} if vm else {})}
            planned = [s for s in plan(p)["sessions"] if {k: s[k] for k in assignment} == assignment]
            if not planned:
                raise ValueError("assignment/seed not present in frozen collection plan")
            events = planned[0].get("events", [])
            if not a.pilot_report:
                raise ValueError("corpus capture requires --pilot-report from an accepted pilot audit")
            # The gate alone decides whether the report is an accepted pilot of this protocol.
            from scripts.campaign import pilot_gate
            _, needed = pilot_gate(a.pilot_report, a.protocol, p)
        else:
            needed = 0
        if shutil.disk_usage(base).free < needed + p["min_free_gib"] * 2**30:
            raise ValueError("insufficient disk budget; archive existing captures first")
        # Immutable start records, including unfinished/failed runs: a boot belongs to
        # one group attempt only, and a group (across its attempts) to one role.
        mine = (campaign, a.group, attempt)
        # A VM's base holds only its own sessions of one campaign; the checks need all of them.
        for path, old in session_records(COLLECTIONS if vm and not diagnostic else base):
            theirs = (old.get("campaign_id"), old["group"], old.get("group_attempt", 1))
            if old["group"] == a.group and old["role"] != a.role:
                raise ValueError("group already belongs to a different split")
            if old["guest_before"]["boot_id"] == before["boot_id"] and theirs != mine:
                raise ValueError("same guest boot already belongs to another group or group attempt")
            if theirs == mine and old["guest_before"]["boot_id"] != before["boot_id"]:
                raise ValueError("one boot must correspond to exactly one collection group attempt")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        session_id = getattr(a, "session_id", None) or f"{stamp}_{a.role}_{a.scenario}"
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,159}", session_id):
            raise ValueError("invalid session ID")
        if schema3:
            cycles = v5["cycles"]
        else:
            cycles = a.cycles if diagnostic and a.cycles else p["pilot_cycles"] if a.role in ("pilot", "diagnostic") else p["cycles"]
        out = base / session_id
        out.mkdir()
        shutil.copyfile(a.protocol, out / "protocol.json")
        prof = ROOT / p["profile"]
        shutil.copytree(prof, out / "profile")
        source_files = [f for directory in MEASUREMENT_DIRS for f in (ROOT / directory).rglob("*")
                        if f.is_file() and (f.suffix in SOURCE_SUFFIXES or f.parent == ROOT / "lab")]
        source_hashes = {str(f.relative_to(ROOT)): digest(f) for f in source_files}
        subprocess.run(user_command(["make", "-C", ROOT / "vmicollect"]), check=True)
        s = p["scenarios"][a.scenario]
        metadata = {"schema": SESSION_SCHEMA, "session_id": out.name,
                    "campaign_id": getattr(a, "campaign_id", None),
                    "vm": vm, "domain": p["domain"],
                    **({"replaces": a.replaces} if getattr(a, "replaces", None) else {}),
                    "role": a.role, "group": a.group, "group_attempt": attempt,
                    # The attempt of the planned session and the mode of its plan (package B9; v5_planned).
                    **({key: v5[key] for key in ("attempt", "plan_mode")} if schema3 and not diagnostic else {}),
                    "scenario": a.scenario, "typ": "benign", "seed": a.seed, "cycles": cycles, "guest_before": before,
                    **({"events": events, "event_grace_s": p["events"]["grace_s"]} if "events" in p else {}),
                    # The planned controls of a session of test_controls (package B8; collection_logs compares them
                    # with controls.json).
                    **({"controls": v5["controls"]} if schema3 and "controls" in v5 else {}),
                    "protocol_sha256": digest(a.protocol), "source_sha256": source_hashes,
                    "lab_sha256": lab, "measurement_sha256": measurement_sources(),
                    "profile_sha256": {str(f.relative_to(prof)): digest(f) for f in prof.rglob("*") if f.is_file()},
                    "collector_sha256": digest(ROOT / "vmicollect/build/vmicollect"),
                    "collector_settings": {"writer": "delta", "fsync": COLLECTOR_FSYNC, "hash": "sha256",
                                           "writer_thread": True, "mlock": COLLECTOR_MLOCK,
                                           "interval_s": p["interval_s"], "full_every": p["full_every"],
                                           "bin_bytes": p["bin_bytes"]},
                    "traffic": v5["traffic"] if schema3 else {
                        "generator": "scripts/host_traffic.py", "profile": "lab", "target": p["target"],
                        "seed": a.seed, "workers": s["workers"], "burst": s["burst"],
                        "catalog_share": s["catalog_share"], "write_share": s["write_share"],
                        "summary_interval_s": 5, "load_model": "closed loop, not a fixed request rate"},
                    "metadata_not_model_inputs": ["scenario", "seed", "traffic", "boot_id", "group", "session_id", "events",
                                                  "controls", "vm", "domain", "attempt", "plan_mode"],
                    "working_storage": storage_identity(base),
                    "host_context": {"host_boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                     "qemu": qemu, "memory": memory, "python": sys.executable,
                                     **({"other_vms": other_vms(p)} if vm else {}),
                                     **({"timers": host_timers()} if schema3 else {})},
                    "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                    "commit_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)),
                    "measurement_dirty": measurement_dirty(),
                    "host": platform.platform(), "created_unix": time.time()}
        write_json(out / "session.json", metadata)
        subprocess.run(user_command(["virsh", "-c", "qemu:///session", "dumpxml", p["domain"]]),
                       stdout=(out / "domain.xml").open("x"), check=True)
        print(f"session: {out}", flush=True)
        capture_session(p, out, metadata, cycles)
        print(f"Audit: python3 scripts/collection.py audit {out}")


class Events:
    """Planned benign events (lab/udalosti.py), offsets from the measurement start.

    One event at a time. Stop always runs, also after a failed start or an
    interruption, and returns the lab to its deployed state. An event counts
    only with guest evidence of both steps and a healthy stack afterwards.
    """

    def __init__(self, p, planned, step):
        self.p, self.step, self.active = p, step, None
        self.records = [dict(event, executed=False) for event in planned]

    def call(self, record, action):
        try:
            return lab_json(self.p, "event", "--event", action, record["type"], timeout=240)
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}

    def tick(self, origin):
        now = time.time()
        if self.active is not None:
            record = self.records[self.active]
            if now >= origin + record["start_s"] + record["duration_s"]:
                if not self.stop():
                    raise ValueError("lab not restored after event " + record["type"])
            return
        for index, record in enumerate(self.records):
            if "host_start_unix" not in record and now >= origin + record["start_s"]:
                self.active = index  # Before the call: an interruption must still stop it.
                record["host_start_unix"] = time.time()
                record["start"] = self.call(record, "start")
                record["host_started_unix"] = time.time()
                self.step("event-start", type=record["type"], ok=record["start"].get("ok"))
                if not record["start"].get("ok") and not self.stop():
                    raise ValueError("lab not restored after event " + record["type"])
                return

    def stop(self):
        record, self.active = self.records[self.active], None
        record["host_stop_unix"] = time.time()
        record["stop"] = self.call(record, "stop")
        record["host_stopped_unix"] = time.time()
        # The guest computes the effect in stop, before it restores the lab (lab/udalosti.py; labctl keeps it in
        # the reply); the log audit reads it at the top of the record, so a failed stop call leaves none.
        record["effect"] = record["stop"].get("effect")
        restored = record["stop"].get("ok") is True and record["stop"].get("health") == 200
        record["executed"] = record.get("start", {}).get("ok") is True and restored
        self.step("event-stop", type=record["type"], executed=record["executed"])
        return restored

    def close(self, path):
        if self.active is not None:
            self.stop()
        write_json(path, {"schema": "hyptcn3/session-events/1", "events": self.records,
                          "note": "Benign operational events; host times bound each event, guest replies are evidence."})


def control_record(item):
    """The record of a planned control in controls.json before it runs (design B8, section 1.4): the plan's item as it
    is, but its class A or B under kind_class; class is the occurrence's, control or control_negative by its
    polarity (protocol_v5.CONTROL_RECORD_CLASS), and executed is false until it ran."""
    record = {key: value for key, value in item.items() if key != "class"}
    record.update(kind_class=item.get("class"), executed=False,
                  **{"class": protocol_v5.CONTROL_RECORD_CLASS.get(item.get("polarity"))})
    return record


class Controls:
    """Planned controls of role test_controls (lab/udalosti.py, package B8), offsets from the measurement start.

    One occurrence at a time, run as the events are (Events): its start at start_s, its stop at start_s +
    duration_s. The start passes the session's starting levels (`levels`, read before the warmup) and the protocol's
    tolerance (controls.baseline, null until G2): the guest evaluates the return predicate first and starts nothing
    when it does not hold (skeleton B8 section 3: no waiting, no retry). The stop always runs, also after a start that
    failed or was refused and after an interruption: the guest evaluates the effect while the occurrence is in place,
    stops it and evaluates the cleanup. Each record keeps the guest's baseline, effect and cleanup at its top
    (labctl keeps them in its replies, a malformed one as false), and the occurrence is executed only when it
    started, both calls succeeded and the stack is healthy afterwards. The log audit reads nothing else of it."""

    # Protocol v6 (scripts/audit_v6.py ROLLING_RULE): the levels are sampled every LEVEL_SAMPLE_S while no control
    # runs, and a start compares with their median over v6.audit.rolling_median_s within the relative tolerance.
    LEVEL_SAMPLE_S = 60

    def __init__(self, p, planned, step, levels=None, clock=time.time):
        self.p, self.step, self.levels, self.active, self.clock = p, step, levels, None, clock
        self.records = [control_record(item) for item in planned]
        self.rolling = p["v6"]["audit"] if audit_v6.is_v6(p) else None
        self.samples, self.sampled = [], None

    def sample(self, now):
        """One level sample (labctl levels) when LEVEL_SAMPLE_S passed since the last one (v6 only)."""
        if self.rolling is None or self.sampled is not None and now - self.sampled < self.LEVEL_SAMPLE_S:
            return
        self.sampled = now
        try:
            levels = lab_json(self.p, "levels", timeout=60)
        except (subprocess.SubprocessError, OSError, ValueError):
            return
        parts = {k: levels[k] for k in self.rolling["control_tolerance_rel"] if type(levels.get(k)) in (int, float)}
        if parts:
            self.samples.append((now, parts))

    def start_levels(self, record):
        """(levels, tolerance) of a control's start: v5 the session's levels_before and controls.baseline; v6 the
        rolling median and the relative band (its record keeps both and the sample count), levels_before and
        controls.baseline when no sample lies in the window yet."""
        if self.rolling is None:
            return self.levels, self.p["controls"]["baseline"]
        median = audit_v6.rolling_levels(self.samples, self.clock(), self.rolling["rolling_median_s"])
        if median is None:
            record["baseline_v6"] = {"rule": "levels_before (no sample in the window)", "samples": 0}
            return self.levels, self.p["controls"]["baseline"]
        band = audit_v6.relative_tolerance(median, self.rolling["control_tolerance_rel"])
        record["baseline_v6"] = {"rule": "rolling median", "median": median, "band": band,
                                 "samples": sum(1 for t, _ in self.samples
                                                if self.clock() - self.rolling["rolling_median_s"] <= t)}
        return dict(self.levels or {}, **median), band

    def call(self, record, action):
        arguments = ["event", "--event", action, record["kind"], "--polarity", record["polarity"],
                     *(["--dose", str(record["dose"])] if record.get("dose") is not None else [])]
        if action == "start":
            levels, tolerance = self.start_levels(record)
            arguments += ["--levels", json.dumps(levels, sort_keys=True), "--tolerance", json.dumps(tolerance)]
        try:
            return lab_json(self.p, *arguments, timeout=240)
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}

    def tick(self, origin):
        now = time.time()
        if self.active is not None:
            record = self.records[self.active]
            if now >= origin + record["start_s"] + record["duration_s"]:
                if not self.stop():
                    raise ValueError("lab not restored after control " + record["kind"])
            return
        self.sample(now)
        for index, record in enumerate(self.records):
            if "host_start_unix" not in record and now >= origin + record["start_s"]:
                self.active = index  # Before the call: an interruption must still stop it.
                record["host_start_unix"] = time.time()
                record["start"] = self.call(record, "start")
                record["host_started_unix"] = time.time()
                record["baseline"] = record["start"].get("baseline")
                started = record["start"].get("ok") is True and record["start"].get("started") is True
                self.step("control-start", kind=record["kind"], polarity=record["polarity"], started=started)
                if not started and not self.stop():
                    raise ValueError("lab not restored after control " + record["kind"])
                return

    def stop(self):
        record, self.active = self.records[self.active], None
        record["host_stop_unix"] = time.time()
        record["stop"] = self.call(record, "stop")
        record["host_stopped_unix"] = time.time()
        record["effect"], record["cleanup"] = record["stop"].get("effect"), record["stop"].get("cleanup")
        restored = record["stop"].get("ok") is True and record["stop"].get("health") == 200
        start = record.get("start", {})
        record["executed"] = start.get("ok") is True and start.get("started") is True and restored
        self.step("control-stop", kind=record["kind"], polarity=record["polarity"], executed=record["executed"])
        return restored

    def close(self, path):
        if self.active is not None:
            self.stop()
        write_json(path, {"schema": protocol_v5.CONTROLS_SCHEMA, "controls": self.records,
                          "note": "Controls on the VM and their paired negatives (package B8); host times bound each "
                                  "occurrence, the guest's baseline, effect and cleanup are its evidence."})


def capture_session(p, out, metadata, cycles):
    owner = (int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])) if "SUDO_UID" in os.environ else None
    guest = out / "guest"
    guest.mkdir()
    if owner:
        os.chown(guest, *owner)  # labctl runs as the VM owner and writes verified copies here.
    status = {"schema": END_SCHEMA, "completed": False, "interrupted": False, "steps": {}}
    children = {}
    interrupts = Interrupts()
    events = Events(p, metadata["events"], lambda name, **values: step(name, **values)) if "events" in metadata else None
    # A session of test_controls (package B8): the levels its controls start against are read in the preflight.
    controls = (Controls(p, metadata["controls"], lambda name, **values: step(name, **values))
                if "controls" in metadata else None)

    def step(name, **values):
        status["steps"][name] = {"unix": time.time(), **values}
        print(json.dumps({"step": name, **values}, default=str)[:400], flush=True)

    def write_guest(name, doc):
        write_json(guest / name, doc)

    try:
        # Preflight, all outside the measured interval: no other generator, a
        # functional stack, guest clock, guest state and a closed log segment.
        subprocess.run(user_command([sys.executable, ROOT / "scripts/labctl.py", "traffic-stop",
                                     *(labctl_args(p) if p.get("vm") else [])]), check=True)
        if foreign_traffic(p):
            raise ValueError("another host_traffic.py is running; refusing to mix traffic")
        if collectors(p["domain"]):
            raise ValueError("another collector is reading this VM; refusing a second one")
        clock = lab_json(p, "clock", timeout=60)
        if abs(clock["offset_s"]) > CLOCK_SYNC_S:
            synced = lab_json(p, "sync-clock", timeout=60)
            clock = {**synced["after"], "synced_from": synced["before"]}
            if abs(clock["offset_s"]) > CLOCK_SYNC_S:
                raise ValueError(f"guest clock offset above {CLOCK_SYNC_S} s after synchronization")
        write_guest("clock_before.json", clock)
        step("clock", offset_s=clock["offset_s"], synced="synced_from" in clock)
        step("health", attempts=wait_healthy(p["target"]))
        smoke = subprocess.run([sys.executable, ROOT / "scripts/lab_smoke.py", "--target", p["target"],
                                "--domain", p["domain"], "--out", out / "preflight_smoke.json"], cwd=ROOT, capture_output=True,
                               text=True, timeout=120)
        if smoke.returncode:
            raise ValueError("preflight functional check failed: " + (smoke.stdout + smoke.stderr)[-500:])
        step("functional-check", result=smoke.stdout.strip()[-200:])
        write_guest("state_before.json", lab_json(p, "state"))
        if controls or p.get("schema") == protocol_v5.SCHEMA:
            # The session's starting levels (lab/guest_state.py levels, proposal 5.4), of every session under schema
            # 3 (package B9): the return predicate before every control compares the guest with them (skeleton B8
            # section 3), its level part and, since B9, the modules loaded at the start (finding S2 of B8).
            levels = lab_json(p, "levels")
            if type(levels) is not dict:
                raise ValueError("the guest's levels are no JSON object")
            write_guest("levels_before.json", levels)
            step("levels", processes=levels.get("processes"),
                 modules=len(levels["modules"]) if type(levels.get("modules")) is list else None)
            if controls:
                controls.levels = levels
        pre = lab_json(p, "segment", "--label", out.name + "-pre", "--dest", guest)
        write_guest("pre_segment.json", pre)
        expected = smoke_rids(out / "preflight_smoke.json")
        seen = {line["rid"]: line["status"] for line in nginx_lines(guest / (out.name + "-pre-nginx-access.jsonl.gz"))
                if line["rid"] in expected}
        if seen != expected:
            raise ValueError("request ID correlation failed for the preflight checks")
        step("pre-segment", lines=pre["files"][0]["lines"], correlated=len(seen))
        # Before any measured load: swapped guest RAM would stall the first full snapshot.
        status["prefault"] = prefault_swapped(metadata["host_context"]["qemu"]["pid"])
        step("prefault", **status["prefault"])
        walk_env = ""
        if p.get("schema") == protocol_v5.SCHEMA:  # TASKS_WALK_RULE (package F): before any measured load.
            walk = tasks_walk_for_session(lab_json(p, "anchor", timeout=60), out / "profile", metadata)
            write_json(out / "tasks_walk.json", walk)
            walk_env = walk["env"]
            step("tasks-walk-inputs", inputs=walk_env)
        if COLLECTOR_MLOCK:
            status["collector_memory"] = collector_memory(metadata["host_context"]["qemu"]["pid"],
                                                          walk=p.get("schema") == protocol_v5.SCHEMA)
            if not status["collector_memory"]["ok"]:
                raise ValueError("not enough free memory for the collector's locked queue; see end.json")
        children["monitor"] = start_child(
            [sys.executable, ROOT / "scripts/host_monitor.py", "run", "--out", out / "host_monitor.jsonl",
             "--interval-s", "1", "--session-id", out.name, "--path", str(out), "--path", "/",
             *(arg for match in monitor_matches(p) for arg in ("--match", match))],
            out / "host_monitor.log")
        children["traffic"] = start_child(traffic_command(p, metadata, out), out / "traffic.log")
        step("warmup", seconds=p["warmup_s"])
        deadline = time.monotonic() + p["warmup_s"]
        while time.monotonic() < deadline:
            for name in ("traffic", "monitor"):
                if children[name].poll() is not None:
                    raise ValueError(f"{name} exited during warmup")
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        metrics = check_warmup(p, out)
        write_json(out / "traffic_before.json", metrics)
        if foreign_traffic(p, {children["traffic"].pid}):
            raise ValueError("another host_traffic.py appeared during warmup")
        os.kill(children["traffic"].pid, signal.SIGUSR1)
        status["measure_start_unix"] = time.time()
        env = dict(os.environ, VMIC_DOMAIN=p["domain"], VMIC_INTERVAL=str(p["interval_s"]),
                   VMIC_FULL_EVERY=str(p["full_every"]), VMIC_OUT=str(out / "raw"), VMIC_FSYNC=str(COLLECTOR_FSYNC).lower(),
                   VMIC_MLOCK=str(COLLECTOR_MLOCK).lower(),
                   VMIC_MANAGED_SESSION="1", VMIC_TASKS_WALK=walk_env)
        status["capture_started_unix"] = time.time()
        children["collector"] = start_child(["bash", "scripts/lab_capture.sh", str(cycles)], out / "capture.log", env)
        step("capture", cycles=cycles)
        checked = 0
        while children["collector"].poll() is None:
            for name in ("traffic", "monitor"):
                if children[name].poll() is not None:
                    raise ValueError(f"{name} exited during capture")
            if shutil.disk_usage(out).free < p["min_free_gib"] * 2**30:
                raise ValueError("disk reserve reached; preserving partial session")
            if time.monotonic() - checked > 15:
                checked = time.monotonic()
                if foreign_traffic(p, {children["traffic"].pid}):
                    raise ValueError("another host_traffic.py appeared during capture")
            if events:
                events.tick(status["measure_start_unix"])
            if controls:
                controls.tick(status["measure_start_unix"])
            time.sleep(1)
        status["capture_finished_unix"] = time.time()
        status["collector_rc"] = children["collector"].returncode
        if children["collector"].returncode:
            raise ValueError("collector failed; see capture.log")
        os.kill(children["traffic"].pid, signal.SIGUSR2)
        status["measure_end_unix"] = time.time()
        status["traffic"] = stop_child(children["traffic"], TRAFFIC_STOP_GRACE_S)
        children.pop("traffic")
        # Request errors or a logging failure (rc 1/3) are audit reasons, not a broken capture.
        status["traffic_rc"] = status["traffic"]["rc"]
        status["guest_after"] = guest_identity(p)
        if not audit_v6.same_guest(p, metadata["guest_before"], status["guest_after"]):
            raise ValueError("guest rebooted or changed during capture")
        if status["guest_after"] != metadata["guest_before"]:  # Protocol v6 only: packages or timers (class C).
            status["guest_drift"] = audit_v6.identity_drift(metadata["guest_before"], status["guest_after"])
        if qemu_process(p["domain"]) != metadata["host_context"]["qemu"]:
            raise ValueError("VM process restarted during capture")
        status["host_memory_after"] = host_memory(metadata["host_context"]["qemu"])
        if p.get("vm"):
            status["other_vms_after"] = other_vms(p)
        # Larger guest logs only now, between measurements.
        segment = lab_json(p, "segment", "--label", out.name, "--dest", guest)
        write_guest("session_segment.json", segment)
        journal = lab_json(p, "journal", "--label", out.name + "-journal", "--since",
                           str(metadata["created_unix"]), "--until", str(time.time()), "--dest", guest)
        write_guest("journal_segment.json", journal)
        write_guest("state_after.json", lab_json(p, "state"))
        write_guest("clock_after.json", lab_json(p, "clock", timeout=60))
        step("guest-evidence", nginx_lines=segment["files"][0]["lines"])
        status["monitor"] = stop_child(children["monitor"], 15)
        children.pop("monitor")
        status["completed"] = True
    except BaseException as exc:
        status["error"] = f"{type(exc).__name__}: {exc}"
        status["interrupted"] = isinstance(exc, InterruptedError)
        raise
    finally:
        try:
            interrupts.disarm()
        except InterruptedError:
            pass  # The first signal landed exactly here; the handler disarmed itself.
        # Collector first, so no snapshot is taken without its generator.
        for name, grace in (("collector", 60), ("traffic", TRAFFIC_STOP_GRACE_S), ("monitor", 15)):
            if name in children:
                status[name] = stop_child(children.pop(name), grace)
        status["signals"] = interrupts.received
        if events:
            try:
                events.close(out / "events.json")
            except OSError as exc:
                status["events_error"] = str(exc)
        if controls:
            try:
                controls.close(out / "controls.json")
            except OSError as exc:
                status["controls_error"] = str(exc)
        # No snapshot without the measured phase: the campaign may retry such an attempt.
        status["measurement_started"] = "measure_start_unix" in status
        if status["interrupted"]:
            status["note"] = ("Interrupted run: the guest log segment was not closed here; the next "
                              "session's pre-segment keeps those nginx lines. Not a usable capture.")
        try:
            status["logs_manifest_sha256"] = write_logs_manifest(out)
        except OSError as exc:
            status["logs_manifest_error"] = str(exc)
        status["written_unix"] = time.time()
        write_json(out / "end.json", status)
        interrupts.restore()
        if owner:
            for path in [out, *out.rglob("*")]:
                os.chown(path, *owner, follow_symlinks=False)


CONTROL_KINDS = {"kontrola_wx_memfd": {"wx", "memfd_fd"}}


def positive_controls(result, events_path, p):
    """Pilot gate: every row fully inside an executed positive control shows its patterns.

    A row counts as inside when its snapshot time lies in [host_started + one
    period, host_stop]. Inside, one python3 process must show every expected
    kind (W+X and memfd). Rows with patterns outside the controls are counted
    and reported, not judged: benign software may legitimately map W+X.
    """
    try:
        events = json.loads(events_path.read_text())["events"]
    except (OSError, ValueError, KeyError):
        return {"problems": ["positive control: events.json missing or unreadable"], "controls": []}
    planned = {c["type"] for c in p["events"]["pilot_controls"]}
    out, problems, inside_any = [], [], set()
    for record in events:
        if record["type"] not in planned:
            continue
        expected = CONTROL_KINDS[record["type"]]
        start, stop = record.get("host_started_unix"), record.get("host_stop_unix")
        rows = [] if start is None or stop is None else [
            i for i, t in enumerate(result["casy"]) if start + p["interval_s"] <= t <= stop]
        inside_any.update(rows)
        hits = 0
        for i in rows:
            kinds = {}
            for pattern in result["quality"][i].get("memory_patterns", []):
                if pattern["comm"] == "python3":
                    kinds.setdefault(pattern["pid"], set()).add(pattern["kind"])
            hits += any(expected <= k for k in kinds.values())
        out.append({"type": record["type"], "executed": record.get("executed") is True,
                    "rows": len(rows), "rows_with_patterns": hits})
        if record.get("executed") is not True:
            problems.append("positive control not executed: " + record["type"])
        elif not rows or hits != len(rows):
            problems.append(f"positive control not detected: {record['type']} {hits}/{len(rows)} rows")
    if {c["type"] for c in out} != planned:
        problems.append("positive control missing from events.json")
    outside = sum(1 for i, q in enumerate(result["quality"])
                  if i not in inside_any and q.get("memory_patterns"))
    return {"problems": problems, "controls": out, "rows_with_patterns_outside": outside}


SKIPPED_TASKS = ("sockets", "memory_patterns")  # The traversals whose skipped tasks the row quality counts.


def analyze_windows(result, p, session, role, recorded_rows=None, counts=None):
    """Audit the frozen input policy while retaining independent integrity gaps.

    Returns rows, windows, the acceptance verdict and the quality summary. The verdict is the one decision
    of features/acceptance.py: `role` selects the assigned length and the tolerance of invalid rows, a
    diagnostic session also passes the length it recorded for itself (`recorded_rows`). What the audit admits
    instead of rejecting is counted into `counts` (a Counter) under its id of the register of exceptions.
    """
    counts = Counter() if counts is None else counts
    verdict, windows, detail = judge(result, p, session, role, recorded_rows)
    # Admitted, so counted (features/audit_policy.py TOLERATED): rows the invalid_rows rule covered, process
    # lists a parser rule closed (below the cap, which is null until G3b), cross-view differences seen in one
    # snapshot only, and integrity checks that could not conclude, by row.
    tolerate(counts, "invalid_rows", len(verdict["tolerated_invalid_seq"] or []))
    tolerate(counts, "rule_closed_rows", len(verdict["facts"]["rule_closed_seq"]))
    tolerate(counts, "unconfirmed_findings", sum(bool(q.get("unconfirmed_findings")) for q in result["quality"]))
    tolerate(counts, "inconclusive_integrity", sum(bool(q["inconclusive"]) for q in result["quality"]))
    policy = protocol_policy(p)
    rows = snimky_z_matice(session, result["matica"], MENA, result["casy"],
                          result["seq"], result["valid"])
    checks = {"syscall_table", "process_cross_view", "modules", "text_integrity"}
    checks.update(name for q in result["quality"] for name in q["inconclusive"])
    quality = {
        "policy": policy,
        "behavior_valid_rows": sum(q["behavior_valid"] for q in result["quality"]),
        "legacy_valid_rows": sum(q["model_valid"] for q in result["quality"]),
        "invalid_input_seq": [seq for seq, good in zip(result["seq"], result["valid"]) if not good],
        # Invalid rows admitted under the rule the session's role gets: the protocol's pre-registered
        # invalid_rows rule, none for a pilot or a role the protocol does not assign.
        "tolerated_invalid_seq": verdict["tolerated_invalid_seq"] or [],
        "integrity_inconclusive_rows": {
            name: sum(name in q["inconclusive"] for q in result["quality"]) for name in sorted(checks)},
        "integrity_finding_rows": sum(bool(q["findings"]) for q in result["quality"]),
        "integrity_findings": sum(len(q["findings"]) for q in result["quality"]),
        # Single-snapshot cross-view differences of the live read; not findings.
        "integrity_unconfirmed_seq": [seq for seq, q in zip(result["seq"], result["quality"])
                                      if q.get("unconfirmed_findings")],
        "integrity_unconfirmed": sum(len(q.get("unconfirmed_findings", [])) for q in result["quality"]),
        # Process lists closed only by the backward walk after a torn forward link.
        "process_walk_prev_seq": [seq for seq, q in zip(result["seq"], result["quality"])
                                  if q.get("process_walk") == "prev"],
        # Process lists cut before a tail node that init_task.prev already named but whose
        # own links were read before it was linked in.
        "process_walk_tail_seq": [seq for seq, q in zip(result["seq"], result["quality"])
                                  if q.get("process_walk") == "tail"],
        # Process lists closed where the consistent forward and backward parts meet on one
        # node read at another moment (guestparse.view _stretnutie, rule 'meet').
        "process_walk_meet_seq": [seq for seq, q in zip(result["seq"], result["quality"])
                                  if q.get("process_walk") == "meet"],
        # Process lists the forward walk closed whose backward walk did not close over the same tasks in reverse:
        # a prev link the forward walk alone does not read (proposal 6.2, recorded only).
        "process_walk_backward_disagrees_seq": [
            seq for seq, q in zip(result["seq"], result["quality"])
            if q.get("process_walk") == "next" and (q.get("process_walk_backward") or {}).get("agrees") is not True],
        # Tasks the socket and memory-pattern traversals skipped (their sockets and pages are not counted), and
        # the rows that record no such count (the traversal returned early, recorded only).
        "skipped_tasks": {name: sum((q.get("skipped_tasks") or {}).get(name) or 0 for q in result["quality"])
                          for name in SKIPPED_TASKS},
        "skipped_tasks_unrecorded_seq": [
            seq for seq, q in zip(result["seq"], result["quality"])
            if any(type((q.get("skipped_tasks") or {}).get(name)) is not int for name in SKIPPED_TASKS)],
    }
    if detail is not None:
        quality["coverage"] = detail
    return rows, windows, verdict, quality


# What values.columns records (design B6a 1.5; the lead's skeleton dokazy/B6/kostra/KOSTRA.md sections 2 and 7).
COLUMNS_NOTE = ("Every column of features.archive.BEHAVIOR_NAMES over the session's measured rows (valid under the "
                "protocol's quality policy, no full snapshot, with a predecessor; features/qualification.py "
                "column_summary): rows, min, max, mean, std (ddof 0), mode (the smallest of the most frequent values), "
                "the share of the rows off the mode and the std of the first difference of consecutive measured rows; "
                "null where there are too few rows. A record only: never a reason of the audit and never in the "
                "register of exceptions. For a session of a sealed role it is a statistic of the features, not a "
                "score, and during a campaign it is read only as a quality check (proposal 10.7).")

MISSING = object()  # A key the audit reads is absent; required() records the reason instead of using a default.


def required(reasons, doc, name, path):
    """The value at the dotted `path` of the JSON object `doc` read from the file `name`.

    When a key on the path is absent it returns MISSING and adds `missing key: <name>:<path>` to `reasons`; the
    check that reads the value is then not evaluated (the missing key is its reason), never passed by a default.
    """
    value = doc
    for key in path.split("."):
        if type(value) is not dict or key not in value:
            reasons.append(f"missing key: {name}:{path}")
            return MISSING
        value = value[key]
    return value


def present(*values):
    return all(value is not MISSING for value in values)


def marked_rows_record(directory, native, metadata, p, flagged, result, invalid=()):
    """The marked rows of a session by event type (package B9b, agent Z, and its fix: F5 and F8 of the verification of
    B9b): marked_rows_by_type, event_occurrences_by_type, marked_rows_outside_events and marked_rows_note of the
    audit's values (features/acceptance.py MARKED_ROWS_RULE; the campaign sums the two maps for its early stop,
    scripts/campaign.py early_stop_check). Under protocol schema 3: every event type of events.types, in the event
    windows of the occurrences of the session's events.json as its log audit takes them (scripts/collection_logs.py
    event_window, with the session's event_grace_s); a session that plans no event and has no events.json has none.
    Beside them invalid_rows_outside_events, the invalid rows alone (`invalid`, their seq) inside no window, by the
    same function and windows (the lead's answer to Q127: the campaign's inline G3b counts its rejections for invalid
    rows outside the event windows, scripts/campaign.py G3B_INVALID_RULE).
    The four counts are null, with the reason as the note, under schemas 1 and 2 (no event types) and when the
    events.json of a session that plans events is missing or cannot be read or windowed: then the rows cannot be told
    by type, and never as 0."""
    from features.acceptance import MARKED_ROWS_RULE, marked_rows_by_type  # The import line above is full.
    types, windows, why = event_types(p) if p.get("schema") == protocol_v5.SCHEMA else None, [], None
    path = directory / "events.json"
    if types is None:
        why = "the protocol names no event types (protocol schema 1 or 2): the marked rows are not counted by type"
    elif native and path.exists():
        try:
            occurrences = json.loads(path.read_text())["events"]
            if type(occurrences) is not list or not all(type(record) is dict for record in occurrences):
                raise TypeError("events is no list of records")
            grace = metadata["event_grace_s"] if occurrences else None
            windows = [(str(record.get("type")), *window) for record in occurrences
                       for window in [event_window(record, grace)] if window is not None]
        except (OSError, ValueError, KeyError, TypeError) as error:
            why = (f"events.json cannot be read or windowed ({type(error).__name__}): the marked rows cannot be told "
                   "by type")
    elif native and metadata.get("events"):
        why = "the session plans events and has no events.json: the marked rows cannot be told by type"
    if why is not None:
        return {"marked_rows_by_type": None, "event_occurrences_by_type": None, "marked_rows_outside_events": None,
                "invalid_rows_outside_events": None, "marked_rows_note": why}
    times = {int(seq): float(t) for seq, t in zip(result["seq"], result["casy"])}
    by_type, occurrences, outside = marked_rows_by_type(flagged, times, windows, types)
    return {"marked_rows_by_type": by_type, "event_occurrences_by_type": occurrences,
            "marked_rows_outside_events": outside,
            "invalid_rows_outside_events": marked_rows_by_type(invalid, times, windows, types)[2],
            "marked_rows_note": MARKED_ROWS_RULE}


def majflt_record(faults):
    """values.collector_majflt of the audit (the lead's answer to question Q29, 2026-11-24; risk capture R4 of the code
    audit): the major faults of the collector's sampling thread during each cycle, capture.rusage.majflt of every
    sidecar (getrusage RUSAGE_THREAD over the cycle, vmicollect/src/collector.c), read under protocol schema 3 only.
    `faults` holds (count, seq) of every sidecar with a usable count, in seq order. The record is {max, max_seq, sum,
    cycles}: the largest count of one cycle, the seq of the first cycle with it, the sum over the cycles counted and
    their number; max, max_seq and sum are null when no sidecar has a usable count, since a missing count or one that
    is no integer of at least 0 is a reason of the audit and never 0. None under schemas 1 and 2 (`faults` None): the
    count is not read there. A count is a reason only above audit.collector_majflt_max, null until G2 by the rule of
    audit.collector_majflt_note; until then it is recorded and printed and never a reason."""
    if faults is None:
        return None
    largest, seq = max(faults, key=lambda item: item[0], default=(None, None))  # The first of equal counts.
    return {"max": largest, "max_seq": seq, "sum": sum(count for count, _ in faults) if faults else None,
            "cycles": len(faults)}


def audit_session(directory, p, protocol_path, output=None):
    """Audit one session directory under protocol `p` (read from `protocol_path`); 0 accepted, 2 refused.

    A managed session (session.json present) must state every key the audit reads from session.json, end.json,
    raw/capture.json and the sidecars: a missing one is the reason `missing key: <file>:<dotted.path>`
    (validate_sidecar still refuses a structurally broken sidecar). The checks with a bound apply only when the
    protocol has an audit section (schema 3, features/audit_policy.py); the record states the section or null
    (values.audit_bounds), what the audit admitted next to the register of exceptions (values.exceptions),
    the timing of the collector (values.timing) and, since package B9b, the flagged rows and the windowed occurrences
    by event type (values.marked_rows_by_type, event_occurrences_by_type and marked_rows_outside_events,
    marked_rows_record), which the campaign sums for its early stop. Under schema 3 it reads the collector's major
    faults of every cycle as well (the lead's answer to Q29): values.collector_majflt (majflt_record), also printed,
    and a reason above audit.collector_majflt_max, which is null until G2.
    """
    directory = Path(directory).resolve()
    native = (directory / "session.json").exists()
    raw = directory / "raw" if native else directory
    metadata = json.loads((directory / "session.json").read_text()) if native else {}
    bounds = audit_bounds(p)
    reasons = []
    need = functools.partial(required, reasons)
    session = "session.json"
    role = cycles = None
    mlock = domain = vmid = MISSING
    if not native:
        reasons.append("historical capture without protocol/session provenance; exploratory only")
    else:
        recorded = need(metadata, session, "protocol_sha256")
        if present(recorded) and recorded != digest(protocol_path):
            reasons.append("protocol hash mismatch")
        end = json.loads((directory / "end.json").read_text()) if (directory / "end.json").exists() else {}
        completed, after = need(end, "end.json", "completed"), need(end, "end.json", "guest_after")
        before = need(metadata, session, "guest_before")
        if present(completed) and not completed or present(after, before) and not audit_v6.same_guest(p, before, after):
            reasons.append("incomplete capture or changed guest identity")
        elif present(after, before) and after != before:  # Protocol v6 (scripts/audit_v6.py IDENTITY_RULE).
            reasons.append("guest packages or timers changed during capture: "
                           + "; ".join(f"{sign}{line}" for sign, line in audit_v6.identity_drift(before, after))[:300])
        hashes = {str(f.relative_to(directory / "profile")): digest(f)
                  for f in (directory / "profile").rglob("*") if f.is_file()}
        profile = need(metadata, session, "profile_sha256")
        if present(profile) and hashes != profile:
            reasons.append("kernel profile changed since capture")
        capture = json.loads((raw / "capture.json").read_text())
        captured = {key: need(capture, "raw/capture.json", "values." + key)
                    for key in ("collector_sha256", "full_every", "interval_s", "mlock")}
        collector = need(metadata, session, "collector_sha256")
        if (present(collector, captured["collector_sha256"]) and captured["collector_sha256"] != collector
                or present(captured["full_every"]) and captured["full_every"] != p["full_every"]
                or present(captured["interval_s"]) and captured["interval_s"] != p["interval_s"]):
            reasons.append("collector binary or temporal settings mismatch")
        # The flag passed to the collector (capture.json) and the one in every sidecar match the session settings.
        mlock = need(metadata, session, "collector_settings.mlock")
        if present(mlock, captured["mlock"]) and captured["mlock"] != mlock:
            reasons.append("collector memory locking differs from session settings")
        # Every sidecar names the session's VM: its domain and the QEMU pid (the eBPF backend writes it as vmid).
        domain, vmid = need(metadata, session, "domain"), need(metadata, session, "host_context.qemu.pid")
        # The VM start forbids swap for the QEMU cgroup (package B5); the session records what it found.
        swap = need(metadata, session, "host_context.memory.qemu_swap_max")
        if present(swap) and swap != "0":
            reasons.append("QEMU swap was not disabled before start")
        # And no QEMU memory in swap at the start (VmSwap 0 kB): swap.max 0 set late keeps the pages swapped before.
        swapped = need(metadata, session, "host_context.memory.qemu_swap_kb")
        if present(swapped) and (type(swapped) is not int or swapped != 0):
            reasons.append("QEMU memory was swapped before start")
        lab = need(metadata, session, "lab_sha256")
        if present(lab, need(metadata, session, "guest_before.stack_manifest")) and guest_mismatch(
                metadata["guest_before"], lab):
            reasons.append("deployed guest files differ from lab/")
        role, cycles = (None if value is MISSING else value
                        for value in (need(metadata, session, "role"), need(metadata, session, "cycles")))
    sidecars = []
    for path in raw.glob("*.json"):
        doc = json.loads(path.read_text())
        if doc.get("schema") == "vmicollect/1":
            validate_sidecar(doc)
            if doc["features"]["bin_bytes"] != p["bin_bytes"]:
                reasons.append("bin width differs from protocol")
            sidecars.append((path, doc))
    sidecars.sort(key=lambda item: item[1]["seq"])
    if not sidecars:
        raise ValueError("no collector sidecars")
    if len(list(raw.glob("*.vmicd"))) != len(sidecars):
        reasons.append("image/sidecar count mismatch")
    # The role decides the assigned length (features/acceptance.py); diagnostic runs are shorter by design and
    # their recorded length is the target. A role the protocol does not assign is rejected by the verdict below.
    assigned, _, assigned_role = assignment(p, role, cycles)
    if assigned_role and len(sidecars) != assigned:
        reasons.append("snapshot count differs from assigned protocol")
    if [d["seq"] for _, d in sidecars] != list(range(len(sidecars))):
        reasons.append("sequence must start at zero and be contiguous")
    source_hashes = {}
    total_bytes = 0
    timing = {"lateness_s": [], "delta_ms": [], "full_ms": []}
    published = {"data_closed_ms": [], "queue_bytes": [], "queue_jobs": [], "queue_wait_ms": []}
    faults = [] if bounds is not None else None  # Q29: (count, seq) of the collector's major faults, schema 3 only.
    first_lateness = MISSING
    for index, (path, side) in enumerate(sidecars):
        name, image = path.name, path.with_suffix(".vmicd")
        sha = digest(image)
        source_hashes[image.name] = sha
        source_hashes[name] = digest(path)
        total_bytes += image.stat().st_size
        full = need(side, name, "output.full")
        if native and present(full) and full != (side["seq"] % p["full_every"] == 0):
            reasons.append("full snapshot cadence differs from protocol")
        if native:
            recorded = need(side, name, "output.sha256")
            if present(recorded) and recorded != sha:
                reasons.append("image checksum mismatch: " + image.name)
        skipped = need(side, name, "sched.skipped_before")
        if side["stats"]["read_errors"] or side["stats"]["filled_zero"] or present(skipped) and skipped:
            reasons.append("read errors/fill/missed slots: " + image.name)
        total = need(side, name, "capture.total_ms")
        if present(total) and total >= p["interval_s"] * 1000:
            reasons.append("collector cycle exceeded period")
        if present(total, full):
            timing["full_ms" if full else "delta_ms"].append(total)
            # A full snapshot reads every guest page, a delta the changed ones only (proposal 6.2).
            if bounds is not None and total > bounds["cycle_ms_max"]["full" if full else "delta"]:
                reasons.append("collector cycle time above the audit bound")
        lateness = need(side, name, "sched.lateness_s")
        first_lateness = lateness if index == 0 else first_lateness
        if present(lateness):
            timing["lateness_s"].append(lateness)
            if bounds is not None and lateness > bounds["lateness_max_s"]:
                reasons.append("cycle start later than the audit bound")
        if native:
            recorded = need(side, name, "output.mlock")
            if present(recorded, mlock) and recorded != mlock:
                reasons.append("collector memory locking differs from session settings")
            side_domain, side_vmid = need(side, name, "vm.domain"), need(side, name, "vm.vmid")
            if present(side_domain, domain) and side_domain != domain or present(side_vmid, vmid) and side_vmid != vmid:
                reasons.append("sidecar VM identity differs from session")
        # A wait for queue memory happens inside the live read and stretches it; it means the writer
        # thread fell far behind. Strict: never accepted, even when the cycle stayed below the period.
        wait = need(side, name, "capture.queue_wait_ms")
        if present(wait) and wait > 0:
            reasons.append("collector waited for queue memory: " + image.name)
        for key, value in (("queue_wait_ms", wait), *((key, need(side, name, "output." + key))
                                                       for key in ("data_closed_ms", "queue_bytes", "queue_jobs"))):
            if present(value):
                published[key].append(value)
        # The lead's answer to Q29: the major faults of the collector's sampling thread during this cycle. Under schema
        # 3 a missing count or one that is no integer of at least 0 is a reason, never 0; one above the bound is
        # another (audit.collector_majflt_max, null until G2: recorded and printed only, majflt_record).
        if faults is not None:
            majflt = need(side, name, "capture.rusage.majflt")
            if present(majflt) and (type(majflt) is not int or majflt < 0):
                reasons.append(f"collector major fault count is not an integer of at least 0: {name}:"
                               "capture.rusage.majflt")
            elif present(majflt):
                faults.append((majflt, side["seq"]))
                if bounds["collector_majflt_max"] is not None and majflt > bounds["collector_majflt_max"]:
                    reasons.append("collector major faults per cycle above the audit bound")
    # Question Q10 to the lead (2026-11-24): under schema 3 the eight memory columns come from the bins of at least
    # analysis.scale.min_bin_pages pages, the bins the normalizer scores; schemas 1 and 2 take every bin (None).
    min_bin_pages = p["analysis"]["scale"]["min_bin_pages"] if p.get("schema") == protocol_v5.SCHEMA else None
    result = retazec(str(raw), str(directory / "profile" if native else ROOT / p["profile"]),
                    p["max_gap_s"], quality_policy=protocol_policy(p), min_bin_pages=min_bin_pages)
    counts = Counter()
    rows, windows, verdict, quality = analyze_windows(result, p, directory.name, role, cycles, counts)
    reasons.extend(verdict["reasons"])
    controls = None
    if native and role == "pilot" and p.get("events", {}).get("pilot_controls"):
        controls = positive_controls(result, directory / "events.json", p)
        reasons.extend(controls["problems"])
    # The timestamp gap and the sampling period are reasons of the verdict (features/acceptance.py).
    if any(b - a != 1 for a, b in zip(result["seq"], result["seq"][1:])):
        reasons.append("sequence gap")
    logs = audit_logs(directory, snapshot_times=result["casy"]) if native else None
    # Publication runs on the collector's writer thread after the cycle: reported, not a gate (the
    # offline corpus depends on the sampling instants only; live latency is a separate experiment).
    # The p95 is nearest rank, as in soft_rt_check and campaign_report.
    closed = sorted(published["data_closed_ms"])
    publication = None if not closed else {
        # data_closed_ms: cycle start to the snapshot data written and closed; the sidecar and both
        # renames follow, so this is a lower bound of the publication time.
        "snapshots": len(closed), "data_closed_ms_max": closed[-1],
        "data_closed_ms_p95": closed[-(-95 * len(closed) // 100) - 1],
        "queue_bytes_max": max(published["queue_bytes"], default=None),
        "queue_jobs_max": max(published["queue_jobs"], default=None),
        "queue_wait_ms_max": max(published["queue_wait_ms"], default=None)}
    if logs is not None:
        reasons.extend("logs: " + problem for problem in logs["problems"])
        counts.update(logs["tolerated"])
    # Recorded for every session, a bound only under schema 3: G2 and G3a judge the bound by this run. The most
    # frequent spacing between burst starts (spacing_mode) is recorded only and never a reason.
    flagged = flagged_seq(verdict["facts"])
    spacing_min = bounds["periodicity"]["min_spacing_rows"] if bounds is not None else 2
    run, spacing = periodic_run(flagged, spacing_min)
    # Phase of the collector's grid: frame 0 was due at its timestamp minus its lateness. Recorded only; the
    # campaign pairs the grids of two VMs (scripts/campaign_grids.py grid_pairs, package B9b).
    phase = (round((sidecars[0][1]["timestamp_unix"] - first_lateness) % p["interval_s"], 6)
             if present(first_lateness) else None)
    # Package B9b: the flagged rows by event type, recorded for every session; the campaign judges them after every
    # audit (features/audit_policy.py early_stop), the audit never does.
    marked = marked_rows_record(directory, native, metadata, p, flagged, result,
                                [row["seq"] for row in verdict["facts"]["invalid_rows"]])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = Path(output).resolve() if output else directory / f"audit_{stamp}.json"
    feature_path = output.with_suffix(".npz")
    save(feature_path, result)
    values = {"accepted": not reasons, "reasons": sorted(set(reasons)),
              "role": role, "protocol_sha256": digest(protocol_path),
              # The verdict of the one acceptance decision; the three fields before it repeat it for older readers.
              "snapshots": verdict["snapshots"], "windows": verdict["windows"],
              "score_coverage": verdict["score_coverage"], "acceptance": verdict,
              "coverage": quality.pop("coverage", None), "logs": logs, "publication": publication,
              **({"positive_controls": controls} if controls is not None else {}),
              "audit_bounds": bounds, "exceptions": exceptions_record(p, counts),
              "timing": {"lateness_s_max": max(timing["lateness_s"], default=None),
                         "delta_ms_max": max(timing["delta_ms"], default=None),
                         "full_ms_max": max(timing["full_ms"], default=None),
                         "periodic_run": {"equal_spacings": run, "spacing": spacing, "min_spacing_rows": spacing_min,
                                          "flagged_rows": len(flagged)},
                         "spacing_mode": spacing_mode(flagged),
                         "grid_phase_s": phase},
              "collector_majflt": majflt_record(faults),
              **marked,
              "auditor_sha256": {str(f.relative_to(ROOT)): digest(f) for f in
                                  (Path(__file__), ROOT / "scripts/collection_logs.py",
                                   ROOT / "scripts/traffic_log.py", ROOT / "scripts/host_monitor.py",
                                   ROOT / "safeguard/features.py", ROOT / "features/audit_policy.py",
                                   ROOT / "scripts/protocol_v5.py", ROOT / "features/qualification.py")},
              "quality": quality,
              # Design B6a 1.5: the summary of every column, recorded only (COLUMNS_NOTE).
              "columns": column_summary(result), "columns_note": COLUMNS_NOTE,
              "raw_bytes": total_bytes, "source_sha256": source_hashes,
              "session_sha256": digest(directory / "session.json") if native else None,
              "extractor_sha256": {str(f.relative_to(ROOT)): digest(f)
                                    for d in ("features", "guestparse") for f in (ROOT / d).rglob("*.py")
                                    if "tests" not in f.parts},
              "features": str(feature_path), "features_sha256": digest(feature_path),
              "layout": result["layout"], "session_dir": str(directory),
              "text_integrity_inconclusive_rows": sum("text_integrity" in q["inconclusive"] for q in result["quality"]),
              "feature_extraction_s": result["trvanie_s"],
              "note": "Offline feature audit. Does not certify live scoring latency, integrity baseline or detection."}
    report = {"schema": "hyptcn3/collection-audit/1", "date": datetime.now(timezone.utc).isoformat(),
              "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "commit_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)),
              "measurement_dirty": measurement_dirty(),
              "host": platform.platform(), "guest": metadata.get("guest_before"),
              "command": " ".join(sys.argv), "n": len(rows), "values": values}
    write_json(output, report)
    print(json.dumps({"report": str(output), **{k: values[k] for k in
                     ("accepted", "reasons", "snapshots", "windows", "score_coverage", "raw_bytes",
                      "collector_majflt")}}, indent=2))
    return 0 if values["accepted"] else 2


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--protocol", type=Path, default=DEFAULT)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("plan")
    run = sub.add_parser("run")
    run.add_argument("--role", choices=["pilot", "diagnostic", "train", "dev", "calibration", "test_benign",
                                        "test_events", "test_controls"],
                     required=True)
    run.add_argument("--scenario", default="steady")
    run.add_argument("--group", required=True)
    run.add_argument("--vm", help="VM name; required for (and only for) a protocol that lists vms")
    run.add_argument("--seed", type=int, required=True)
    run.add_argument("--mode", choices=protocol_v5.MODES,
                     help="Schema 3, a session of a planned role (required, no default): the plan it belongs to, of "
                          "the campaign or of its rehearsal; refused otherwise")
    run.add_argument("--attempt", type=int,
                     help="Schema 3, a session of a planned role (required, no default): " + ATTEMPTS
                          + "; --seed is that attempt's seed; refused otherwise")
    run.add_argument("--pilot-report", type=Path)
    run.add_argument("--session-id", help="Exclusive output name for a frozen campaign assignment")
    run.add_argument("--campaign-id")
    run.add_argument("--replaces", help="Campaign: session ID of the audit-rejected session this one replaces")
    run.add_argument("--expected-boot-id", help="Refuse a boot change since campaign preflight")
    run.add_argument("--expected-qemu", help="JSON identity of the group's QEMU process (refuse restart/restore)")
    run.add_argument("--group-attempt", type=int, default=1, help="Campaign group generation after a recorded restart")
    run.add_argument("--collections-dir", type=Path, help="Diagnostic session base under data/diagnostics")
    run.add_argument("--cycles", type=int, help="Diagnostic runs only: number of snapshots")
    run.add_argument("--rate", type=float,
                     help="Diagnostic runs under schema 3 only: user sessions per second at envelope level 1, required "
                          "when the scenario's rate is null and refused when it is a number")
    run.add_argument("--events", help="Diagnostic runs under schema 3 only: JSON list of {type, start_s, duration_s}, "
                                      "checked against the protocol's events (none without it)")
    run.add_argument("--controls", help="Diagnostic runs under protocol v6 only, never with --events: JSON list of "
                                        "{kind, polarity, dose, start_s, duration_s}, checked as the plan times the "
                                        "controls of test_controls (diagnostic_controls; none without it)")
    audit = sub.add_parser("audit")
    audit.add_argument("directory", type=Path)
    audit.add_argument("--out", type=Path)
    coverage = sub.add_parser("coverage", help="explain score eligibility from an existing NPZ without re-reading RAM")
    coverage.add_argument("archive", type=Path)
    coverage.add_argument("--expected-snapshots", type=int, required=True,
                          help="assigned cycle count, including missing snapshots")
    coverage.add_argument("--out", type=Path)
    check = sub.add_parser(
        "selfcheck", help="self-check of a schema-3 protocol file and its plan (scripts/protocol_v5.py); exit 0 only "
                          "when every check passed: lab_register stays pending until packages B5 and B8 register "
                          "their names in lab/, so the command exits 2 until B8")
    # The skeleton's form `collection.py selfcheck --protocol P` works too: given here, it replaces the global one.
    check.add_argument("--protocol", type=Path, default=argparse.SUPPRESS, help="the protocol file to check")
    check.add_argument("--mode", choices=protocol_v5.MODES, default="campaign")
    check.add_argument("--stage", choices=protocol_v5.STAGES, default="G0",
                       help="every path determined_at assigns to this stage or an earlier one must hold a value")
    check.add_argument("--out", type=Path, help="also write the report to this new file")
    a = ap.parse_args(argv)
    if a.command == "selfcheck":  # It reads the file itself and does not need the loader to pass.
        report = protocol_v5.selfcheck(a.protocol, mode=a.mode, stage=a.stage)
        if a.out:
            write_json(a.out, report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 2
    p = protocol(a.protocol)
    if a.command == "plan":
        print(json.dumps(plan(p), indent=2))
        return 0
    if a.command == "run":
        run_session(a, for_vm(p, a.vm))
        return 0
    if a.command == "coverage":
        data = load(a.archive)
        _, report = scorable_windows(data, p, a.archive.stem, a.expected_snapshots)
        report.update(archive=str(a.archive.resolve()), archive_sha256=digest(a.archive),
                      protocol_sha256=digest(a.protocol), minimum=coverage_gate(p),
                      gate_passed=not report["score_coverage"] < coverage_gate(p),
                      date=datetime.now(timezone.utc).isoformat(),
                      source_sha256={str(f.relative_to(ROOT)): digest(f) for f in
                                     (ROOT / "features/coverage.py", ROOT / "safeguard/features.py")})
        if a.out:
            write_json(a.out, report)
            shown = {"report": str(a.out), **{key: report[key] for key in
                     ("scorable_windows", "expected_snapshots", "score_coverage", "ideal_score_coverage",
                      "gate_possible_at_assigned_length", "gate_passed")}}
        else:
            shown = report
        print(json.dumps(shown, indent=2, ensure_ascii=False, allow_nan=False))
        return 0 if report["gate_passed"] else 2
    return audit_session(a.directory, p, a.protocol, a.out)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, FeatureError, WindowError, subprocess.SubprocessError) as error:
        print(f"collection: {error}", file=sys.stderr)
        sys.exit(2)
