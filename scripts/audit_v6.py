"""Protocol v6 audit: the classes A/B/C of the v5 audit's reasons and the labels of the noise windows (phase G; the
lead's design ~/hyptcn3-logs/v6/NAVRH_PROTOKOL_V6_PREVADZKA.sk.md section 4, assignment ZADANIE_G section 2.4).

    python -m scripts.audit_v6 classify --protocol P --session DIR --audit AUDIT.json [--executed sum_vykonany.jsonl ...]
                                        [--v0 v0_<vm>.jsonl] [--peer SESSION_DIR ...] --out audit_v6.json

The v5 audit (scripts/collection.py audit_session) runs unchanged and decides its reasons as before; this module only
sorts them (CLASS_RULE):
  A  validity of the measurement: integrity and hashes, read errors, a missed deadline (a slot not taken before the
     next one: "collector cycle exceeded period", a timing gap, missed slots), VM identity, mlock, the protocol hash,
     torn evidence, the scored rows under the gate. A session with a reason of class A is refused.
  B  validity of an inserted trial: an event or a control that did not run, had no effect or found its preconditions
     unmet. The event or the control is dropped from the evaluation, the session stays.
  C  state of the environment: failed requests, restarts outside events, nginx and journal errors, unknown requests,
     QEMU swap, the cycle-time bounds of v5 (0.5 s lateness, 1.5 s delta, 3.5 s full), collector queue waits and
     major faults, the traffic realism, the host monitor. Never a refusal; a label of the session and of its windows.
A reason no rule names is class A and listed as unclassified (UNKNOWN_RULE): a new reason never passes unseen.

TIMEOUT_RULE: nginx_mismatch and nginx_timestamp (the nginx line of a request differs from its client record) have no
rule. The v5 audit exempts them inside an event window, because a client timeout leaves nginx 499 or the late upstream
status and a late timestamp; in v6 a noise step or the host's load slows the guest outside events too (dummy D0,
2026-12-24 17:16Z: both full snapshots at once and log_spam). They become class C only when a recount over the whole
session finds exactly the number the v5 audit counted and each of them is a request its client recorded as a timeout;
otherwise they stay class A and unclassified. The recount leaves out the event windows the v5 audit stored
(v5_event_windows: the executed times with their grace), the plan's only when the audit holds none.

LABEL_RULE: the windows of a session are the executed noise steps (sum_vykonany.jsonl of scripts/sum_v6.py: start to
end plus the horizon analysis.horizon_s; its own steps and every host step H that overlaps its measurement, the
archiver of skuska/dummy_v6.py too), the bursts of the V0 bots (v0_<vm>.jsonl, gaps under 10 s join a burst) and
the failed requests of the profile clients outside every event window (traffic_requests.jsonl, joined over 10 s gaps);
every scored snapshot time gets the labels whose window holds it. The labels serve the secondary analysis (the false
alarm rate with and without masking the noise windows) and are no input of a model.

ZBERAC_IO_RULE (the lead's note of 2026-12-24T20:25:25Z, point 2): the collector's own writes are an effect of the
observer, not noise of the environment, and get their own label zberac_io, which the analysis can mask and report
for VO1/E5. Its windows are the runs of host monitor seconds (host_monitor.jsonl of the session) in which the disk
that holds a collector's output is busy at least zberac_io.util_pct, overlapping [t - before_s, t + after_s] of a full
snapshot t of that collector and cut to begin at t - before_s at the earliest (dummy D1 run 2: at a base load of 40 %
on sda single busy seconds before the snapshot joined the run, which then began 17 s before it), for every collector of the host (the session's own and those of the --peer sessions
running beside it; their raw sidecars, or after raw/ is gone the je_plna rows of their audited features), lasting at
least min_s, joined over gaps under 10 s. The host monitor records every disk, so a peer writing to another disk
(D2: v6b on the HDD) is judged on that disk. A failed profile request inside such a window counts in it and makes no request_failed window, and
the timeouts TIMEOUT_RULE moves to class C are counted inside and outside these windows (dummy D0 17:15:53-17:16:49Z:
both full snapshots at once on the SSD of both qcow2 images, sda 100 % busy for 56 s, 3268 MB written).

RETRY_RULE (the lead's note of 2026-12-24T22:56:06Z on RETRY_THINK_RULE): the retries of layer V0 (v6.V0.retry_5xx,
scripts/host_traffic.py UserClient.request) are checked, not taken on trust. Each request record with "retry" k >= 1
(rid <rid>-r<k>) must have k at most retry_5xx.max (a retry is a repetition: the first sending of a step is no retry),
its try k - 1 in the log, that try answered 5xx not intended by its step or timed out, and its start at least
backoff_s[k - 1] and at most backoff_s[k - 1] + RETRY_LAG_S after that try's end (the generator's own delay, as
THINK_LAG_S of think_time; dummy D1 run 1 of v6a: 93642 retries, delay at most 0.53 s). A deviation is class C,
"generator: retry_5xx:<kind>" (over_max; previous_missing: try k - 1 not in the log or answered 2xx; after_no_5xx;
backoff), never A. The evidence counts the requests, the retries and their share per session.

ROLLING_RULE (controls, design section 4): the return predicate of a control compares the levels at its start with
the median of the levels sampled in the rolling_median_s before it (rolling_levels), within a tolerance relative to
that median (relative_tolerance), not with a fixed band around the session's levels_before.
"""
import argparse
import json
import re
import statistics
from datetime import datetime
from pathlib import Path

SCHEMA = "hyptcn3/audit-v6/1"
CLASSES = ("A", "B", "C")
JOIN_GAP_S = 10.0  # Requests closer than this form one window (LABEL_RULE).

# CLASS_RULE: (class, regular expression over the reason) in order; the first match decides.
RULES = [
    # B: inserted trials (events and controls) of the log audit and of the collection.
    ("B", r"^logs: (event_not_started|event_not_stopped|event_not_executed|event_without_effect|events|executed|"
          r"expected|control_[a-z_]+|negative_[a-z_]+)(:|$)"),
    # C: the environment.
    ("C", r"^logs: (request_failed|nginx_unknown_request|journal_error_or_loss|service_restarted_outside_event|"
          r"service_restarted|nginx_error_log_nonempty|qemu_swap|monitor|traffic|offered_load|"
          r"nginx_request_count|service_request_count|forwarded_rid|service_catalog_call|"
          r"collector_warning_unlisted|traffic_phase_times_disagree|outcome|status|requests|rid|auth)(:|$)"),
    ("C", r"^collector cycle time above the audit bound$"),
    ("C", r"^cycle start later than the audit bound$"),
    ("C", r"^collector waited for queue memory: "),
    ("C", r"^collector major faults per cycle above the audit bound$"),
    ("C", r"^QEMU (swap was not disabled|memory was swapped) before start$"),
    ("C", r"^periodicity"),
    ("C", r"^guest packages or timers changed during capture"),
    # A: the measurement.
    ("A", r"^(protocol hash mismatch|incomplete capture or changed guest identity|kernel profile changed since capture|"
          r"collector binary or temporal settings mismatch|collector memory locking differs from session settings|"
          r"deployed guest files differ from lab/|bin width differs from protocol|image/sidecar count mismatch|"
          r"snapshot count differs from assigned protocol|sequence must start at zero and be contiguous|"
          r"full snapshot cadence differs from protocol|sidecar VM identity differs from session|sequence gap|"
          r"collector cycle exceeded period|historical capture without protocol/session provenance)"),
    ("A", r"^(image checksum mismatch|read errors/fill/missed slots): "),
    ("A", r"^collector major fault count is not an integer"),
    ("A", r"^(role|rows|sequence|timing:gap|timing:period|invalid_rows|rule_closed|integrity|coverage)"),
    ("A", r"^logs: (protocol_hash|torn_evidence|collector_errors_or_missed_slots|collector_hash|collector_exit_code|"
          r"collector_end_missing_or_duplicate|collector_error_log|evidence_unreadable|missing_evidence|"
          r"missing_manifest_entry|snapshot_outside_measure|invalid_measure_interval|boot_id|kernel|guest_after|"
          r"schema|session_id|config|traffic_config|completed|final|child_exit|measure|cycles|"
          r"session_schema|end_schema|session_identity|incomplete_capture|guest_identity_changed|"
          r"[a-z_]+:unreadable)(:|$)"),
]
_COMPILED = [(c, re.compile(r)) for c, r in RULES]


def classify_reason(reason):
    """(class, unclassified) of one reason of the v5 audit by CLASS_RULE and UNKNOWN_RULE."""
    for cls, pattern in _COMPILED:
        if pattern.search(reason):
            return cls, False
    return "A", True


def classify(reasons):
    """{"A": [...], "B": [...], "C": [...], "unclassified": [...], "accepted": bool} of a list of reasons."""
    out = {c: [] for c in CLASSES}
    out["unclassified"] = []
    for reason in reasons:
        cls, unknown = classify_reason(str(reason))
        out[cls].append(reason)
        if unknown:
            out["unclassified"].append(reason)
    out["accepted"] = not out["A"]
    return out


def dropped_trials(reasons_b, session):
    """The events and controls class B drops (by the type or kind a reason names; all of them when it names none)."""
    names = {r.split(":", 2)[2] if r.count(":") >= 2 else None for r in reasons_b}
    out = []
    for key, field in (("events", "type"), ("controls", "kind")):
        for item in session.get(key) or []:
            if None in names or item.get(field) in names:
                out.append({"trial": key[:-1], "name": item.get(field), "start_s": item.get("start_s")})
    return out


# ---------------------------------------------------------------------------------------------------------------

def unix(stamp):
    return datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()


def join(times, gap=JOIN_GAP_S):
    """[(start, end, count)] of sorted times joined over gaps under `gap`."""
    out = []
    for t in sorted(times):
        if out and t - out[-1][1] < gap:
            out[-1] = (out[-1][0], t, out[-1][2] + 1)
        else:
            out.append((t, t, 1))
    return out


def noise_windows(executed_rows, session_id, horizon_s, measure=None):
    """Windows of the executed noise steps of a session (LABEL_RULE): its own steps, and every step of layer H (the
    host's, the archiver's too) whose time overlaps the session's measurement (start, end), whichever session
    planned it: the host's load reaches every VM; a host step outside the measurement labels no session, its own
    neither."""
    out = []
    for row in executed_rows:
        if not row.get("executed") or "start_unix" not in row:
            continue
        if row.get("layer") == "H" and measure is not None:
            if not (row["start_unix"] < measure[1] and row["end_unix"] + horizon_s > measure[0]):
                continue  # The archiver names its session but runs after its measurement.
        elif row.get("session") != session_id:
            continue
        out.append({"source": "noise", "layer": row["layer"], "kind": row["type"], "id": row["id"],
                    "start_unix": row["start_unix"], "end_unix": row["end_unix"],
                    "horizon_end_unix": row["end_unix"] + horizon_s, "effect": row.get("effect")})
    return out


BURST_MIN = 5  # Bot requests joined into one window from this many on are a burst.


def bot_windows(v0_rows, start, end, horizon_s):
    """Windows of the bursts of the V0 bots. The single bot requests are background of ordinary operation like the
    health checks (design section 7.1: V0 and V1 are part of clean operation) and label nothing."""
    times = [r["t_unix"] for r in v0_rows if r.get("kind") == "bot" and start <= r.get("t_unix", 0) <= end]
    return [{"source": "V0", "layer": "V0", "kind": "bot_burst", "start_unix": a, "end_unix": b,
             "horizon_end_unix": b + horizon_s, "requests": n} for a, b, n in join(times) if n >= BURST_MIN]


def failure_windows(requests_path, event_windows, horizon_s, io_windows=()):
    """Windows of failed profile requests outside every event window (the C state of request_failed); a failure inside
    a zberac_io window counts there instead (ZBERAC_IO_RULE)."""
    times = []
    if requests_path is None or not Path(requests_path).exists():
        return []
    with Path(requests_path).open() as rows:
        for line in rows:
            if '"outcome": "ok"' in line or '"outcome":"ok"' in line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("type") != "request" or r.get("outcome") == "ok" or r.get("phase") != "measure":
                continue
            if r.get("intended_status") is not None and r.get("status") == r["intended_status"]:
                continue  # A deliberate client error of the v5 profiles, answered as intended, is no failure.
            t = unix(r["t_start_utc"])
            if any(a <= t <= b for a, b in event_windows):
                continue
            t_end = unix(r["t_end_utc"]) if r.get("t_end_utc") else t
            io = next((w for w in io_windows if t <= w["end_unix"] and t_end >= w["start_unix"]), None)
            if io is not None:
                io["failed_requests"] += 1
                continue
            times.append(t)
    return [{"source": "C", "layer": "C", "kind": "request_failed", "start_unix": a, "end_unix": b,
             "horizon_end_unix": b + horizon_s, "requests": n} for a, b, n in join(times)]


RETRY_LAG_S = 1.0  # RETRY_RULE: the generator's own delay after a back-off (scripts/traffic_log.py THINK_LAG_S).
RETRY_KINDS = ("over_max", "previous_missing", "after_no_5xx", "backoff")


def retry_check(requests_path, rule):
    """RETRY_RULE: the evidence of the retries of one session's request log and its deviations by kind; None without
    a rule (v5) or a log."""
    if rule is None or requests_path is None or not Path(requests_path).exists():
        return None
    limit, backoff = rule["max"], [float(x) for x in rule["backoff_s"]]
    requests, failed, retries = 0, {}, []  # failed: rid -> (retry, may_retry, t_end_mono) of tries not answered 2xx.
    with Path(requests_path).open() as rows:
        for line in rows:
            if '"type": "request"' not in line and '"type":"request"' not in line:
                continue
            requests += 1
            if ('"outcome": "ok"' in line or '"outcome":"ok"' in line) and '"retry"' not in line:
                continue
            r = json.loads(line)
            if r.get("type") != "request":
                continue
            k = r.get("retry") or 0
            may = (r.get("outcome") == "timeout" or r.get("outcome") == "http_error" and type(r.get("status")) is int
                   and r["status"] >= 500 and r["status"] != r.get("intended_status"))
            failed[r["rid"]] = (k, may, r.get("t_end_mono"))
            if k:
                retries.append((r["rid"], k, r.get("t_start_mono")))
    kinds, examples, gaps, chains = {kind: 0 for kind in RETRY_KINDS}, [], {}, {}
    for rid, k, start in retries:
        base = rid.rsplit("-r", 1)[0]
        before = failed.get(base if k == 1 else f"{base}-r{k - 1}")
        kind = None
        if k > limit:
            kind = "over_max"
        elif before is None:
            kind = "previous_missing"
        elif not before[1]:
            kind = "after_no_5xx"
        else:
            gap = start - before[2]
            gaps.setdefault(k, []).append(gap)
            if not backoff[k - 1] <= gap <= backoff[k - 1] + RETRY_LAG_S:
                kind = "backoff"
        if kind:
            kinds[kind] += 1
            if len(examples) < 5:
                examples.append({"rid": rid, "retry": k, "kind": kind})
        chains[base] = max(chains.get(base, 0), k)
    lengths = {}
    for k in chains.values():
        lengths[str(k)] = lengths.get(str(k), 0) + 1
    return {"requests": requests, "retries": len(retries), "share": round(len(retries) / requests, 6) if requests else None,
            "steps_retried": len(chains), "steps_by_retries": dict(sorted(lengths.items())),
            "gap_s": {str(k): {"n": len(g), "min": round(min(g), 4), "median": round(statistics.median(g), 4),
                               "max": round(max(g), 4), "bound": [backoff[k - 1], backoff[k - 1] + RETRY_LAG_S]}
                      for k, g in sorted(gaps.items())},
            "deviations": kinds, "examples": examples}


TIMEOUT_KEYS = ("nginx_mismatch", "nginx_timestamp")


def reported_count(reasons, key):
    """How many problems of `key` the v5 log audit counted (traffic_log.Problems: LIMIT details, the rest key:more:N)."""
    count = 0
    for reason in reasons:
        reason = str(reason)
        if reason.startswith(f"logs: {key}:more:"):
            count += int(reason.rsplit(":", 1)[1])
        elif reason == f"logs: {key}" or reason.startswith(f"logs: {key}:"):
            count += 1
    return count


def nginx_recount(session_dir, session_id, event_windows):
    """{key: [(rid, client outcome, client start, client end)]} of the comparisons nginx_mismatch and nginx_timestamp of collection_logs
    correlation, repeated over the whole session: the last client record of each rid (traffic_requests.jsonl) against
    each nginx line of the session's segment with that rid; the health polls without a rid, unknown rids and requests
    inside an event window (as the v5 audit's `during`, here by the session's events) are left out as there."""
    import gzip
    requests = {}
    for row in read_jsonl(Path(session_dir) / "traffic_requests.jsonl"):
        if row.get("type") == "request" and row.get("rid"):
            requests[row["rid"]] = row
    during = {rid for rid, r in requests.items()
              if any(a <= unix(r["t_start_utc"]) <= b or a <= unix(r["t_end_utc"]) <= b for a, b in event_windows)}
    out = {key: [] for key in TIMEOUT_KEYS}
    with gzip.open(Path(session_dir) / "guest" / f"{session_id}-nginx-access.jsonl.gz", "rt") as lines:
        for line in lines:
            row = json.loads(line)
            req = requests.get(row.get("rid"))
            if req is None or row["rid"] in during:
                continue
            if not (row.get("forwarded_rid") == row["rid"] and row.get("status") == req.get("status")
                    and row.get("method") == req.get("method") and row.get("uri") == req.get("route")):
                out["nginx_mismatch"].append((row["rid"], req.get("outcome"), *span(req)))
            if not unix(req["t_start_utc"]) - 1 <= float(row["msec"]) <= unix(req["t_end_utc"]) + 1:
                out["nginx_timestamp"].append((row["rid"], req.get("outcome"), *span(req)))
    return out


def span(request):
    return unix(request["t_start_utc"]), unix(request["t_end_utc"])


def timeout_rule(classes, reasons, session_dir, session_id, event_windows, io=()):
    """TIMEOUT_RULE: moves nginx_mismatch and nginx_timestamp from class A to C when the recount (nginx_recount) finds
    exactly as many as the v5 audit counted and every one of them belongs to a request its client recorded as a
    timeout; otherwise they stay class A and unclassified. Returns the evidence per key, with the requests inside and
    outside the zberac_io windows `io` (ZBERAC_IO_RULE)."""
    evidence = {}
    if not any(r == f"logs: {k}" or str(r).startswith(f"logs: {k}:") for r in classes["A"] for k in TIMEOUT_KEYS):
        return evidence
    try:
        recount = nginx_recount(session_dir, session_id, event_windows)
    except (OSError, ValueError, KeyError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    for key in TIMEOUT_KEYS:
        named = [r for r in classes["A"] if r == f"logs: {key}" or str(r).startswith(f"logs: {key}:")]
        if not named:
            continue
        found = recount[key]
        timeouts = sum(f[1] == "timeout" for f in found)
        applied = reported_count(reasons, key) == len(found) == timeouts
        inside = sum(any(a <= w["end_unix"] and b >= w["start_unix"] for w in io) for _, _, a, b in found)
        evidence[key] = {"reported": reported_count(reasons, key), "recounted": len(found), "client_timeouts": timeouts,
                         "applied": applied, "in_zberac_io": inside, "outside_zberac_io": len(found) - inside}
        if applied:
            classes["A"] = [r for r in classes["A"] if r not in named]
            classes["unclassified"] = [r for r in classes["unclassified"] if r not in named]
            classes["C"] += named
    classes["accepted"] = not classes["A"]
    return evidence


# ---------------------------------------------------------------------------------------------------------------
# ZBERAC_IO_RULE.

def full_snapshot_times(session_dir):
    """(source, [unix]) of the full snapshots of one session: its raw sidecars (schema vmicollect/1, output.full), or
    without raw/ the je_plna rows of the features its audit_v6.json names; (None, []) when neither is there."""
    session_dir = Path(session_dir)
    raw = session_dir / "raw"
    if raw.is_dir():
        times = []
        for path in sorted(raw.glob("*.json")):
            try:
                doc = json.loads(path.read_text())
            except ValueError:
                continue
            if doc.get("schema") == "vmicollect/1" and doc.get("output", {}).get("full"):
                times.append(float(doc["timestamp_unix"]))
        return "raw", times
    v6 = session_dir / "audit_v6.json"
    if v6.exists():
        audit = json.loads(Path(json.loads(v6.read_text())["audit"]).read_text())
        features = audit.get("values", audit).get("features")
        if features and Path(features).exists():
            from features import archive
            from features.snapshot import MENA
            data = archive.load(features)
            column = MENA.index("je_plna")
            return "features", [float(t) for t, row in zip(data["casy"], data["matica"]) if row[column] > 0]
    return None, []


def disk_of(path):
    """The whole disk (e.g. sda) that holds `path`, from its device number in /sys/dev/block."""
    import os
    dev = os.stat(path).st_dev
    node = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve()
    return node.parent.name if (node / "partition").exists() else node.name


def disk_busy(monitor_path, disk):
    """[(unix, util_pct, written_MB)] of `disk` per host monitor sample (deltas of io_ms and sectors_written)."""
    out, prev = [], None
    for row in read_jsonl(monitor_path):
        if row.get("type") != "sample" or disk not in (row.get("disks") or {}):
            continue
        t, d = unix(row["t_utc"]), row["disks"][disk]
        if prev is not None and t > prev[0]:
            out.append((t, 100 * (d["io_ms"] - prev[1]["io_ms"]) / ((t - prev[0]) * 1000),
                        (d["sectors_written"] - prev[1]["sectors_written"]) * 512 / 1e6))
        prev = (t, d)
    return out


def io_windows(session_dir, peers, rule, horizon_s, measure):
    """(windows, evidence) of ZBERAC_IO_RULE for one session: per collector (the session's and its peers') the disk
    that holds its output, and that disk's busy seconds in the session's host monitor after its full snapshots."""
    session_dir = Path(session_dir)
    evidence = {"sessions": {}}
    fulls = {}  # disk -> [(time, session name)]
    for directory in [session_dir, *peers]:
        source, times = full_snapshot_times(directory)
        row = evidence["sessions"][Path(directory).name] = {"source": source, "full_snapshots": len(times)}
        if not times:
            continue
        try:
            row["disk"] = disk_of(directory)
        except OSError as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"
            continue
        fulls.setdefault(row["disk"], []).extend((t, Path(directory).name) for t in times)
    monitor = session_dir / "host_monitor.jsonl"
    if not monitor.exists():
        return [], dict(evidence, error="no host_monitor.jsonl")
    windows = []
    for disk, items in sorted(fulls.items()):
        busy = [(t, w) for t, util, w in disk_busy(monitor, disk) if util >= rule["util_pct"]]
        runs = []  # [[(time, written MB)] of busy seconds joined over gaps under JOIN_GAP_S]
        for t, written in busy:
            if runs and t - runs[-1][-1][0] < JOIN_GAP_S:
                runs[-1].append((t, written))
            else:
                runs.append([(t, written)])
        for run in runs:
            start, end = run[0][0], run[-1][0]
            near = [(t, name) for t, name in items if start <= t + rule["after_s"] and end >= t - rule["before_s"]]
            if not near:
                continue
            clip = min(t for t, _ in near) - rule["before_s"]  # The observer's writes start with its snapshot.
            run = [x for x in run if x[0] >= clip]
            if len(run) < rule["min_s"]:
                continue
            start, written, seconds, near = run[0][0], sum(w for _, w in run), len(run), sorted({n for _, n in near})
            if measure is not None and not (start <= measure[1] and end >= measure[0]):
                continue
            windows.append({"source": "host_monitor", "layer": "zberac", "kind": "zberac_io", "start_unix": start,
                            "end_unix": end, "horizon_end_unix": end + horizon_s, "disk": disk,
                            "busy_seconds": seconds, "written_mb": round(written), "full_snapshots_of": near,
                            "failed_requests": 0})
    return sorted(windows, key=lambda w: w["start_unix"]), evidence


def row_labels(times, windows):
    """[[labels]] of every snapshot time: the kinds whose window [start, horizon_end] holds it."""
    return [sorted({w["kind"] for w in windows if w["start_unix"] <= t <= w["horizon_end_unix"]}) for t in times]


# ---------------------------------------------------------------------------------------------------------------
# IDENTITY_RULE (v6): the guest's identity is its kernel, boot, machine and the hashes of the deployed lab files; the
# package versions and the active timers of the identity's manifest are the state of a maintained server, which the
# security updates and the administrator of layers V1 and V2 change by design: a change of them is class C.

def is_v6(p):
    return type(p) is dict and type(p.get("v6")) is dict


def identity_core(identity):
    """(kernel, boot_id, machine_id, the sha256 lines of the manifest) of a guest identity."""
    if type(identity) is not dict:
        return None
    manifest = identity.get("stack_manifest") if type(identity.get("stack_manifest")) is list else []
    files = tuple(line for line in manifest if type(line) is str and re.fullmatch(r"[0-9a-f]{64}  /\S+", line))
    return identity.get("kernel"), identity.get("boot_id"), identity.get("machine_id"), files


def identity_drift(before, after):
    """The manifest lines (packages, timers) that differ between two identities: [("-", line) | ("+", line)]."""
    def rest(identity):
        manifest = identity.get("stack_manifest") if type(identity) is dict else None
        core = set(identity_core(identity)[3]) if type(identity) is dict else set()
        return [line for line in (manifest if type(manifest) is list else []) if line not in core]
    b, a = rest(before), rest(after)
    return [("-", line) for line in b if line not in a] + [("+", line) for line in a if line not in b]


def same_guest(p, before, after):
    """True when the guest is the same by the rule of the protocol: v6 IDENTITY_RULE, else the whole identity."""
    return identity_core(before) == identity_core(after) if is_v6(p) else before == after


# ---------------------------------------------------------------------------------------------------------------
# ROLLING_RULE.

def rolling_levels(samples, now, window_s):
    """{part: median} of the level samples [(unix, {part: value})] in [now - window_s, now); None without one."""
    inside = [levels for t, levels in samples if now - window_s <= t < now]
    if not inside:
        return None
    parts = sorted(set.intersection(*(set(levels) for levels in inside)))
    return {part: statistics.median(levels[part] for levels in inside) for part in parts}


def relative_tolerance(levels, relative):
    """{part: [-r * |median|, r * |median|]} for the parts `relative` names (the guest's level_part band)."""
    return {part: [-relative[part] * abs(levels[part]), relative[part] * abs(levels[part])]
            for part in sorted(relative) if part in levels}


def predicate(now_levels, samples, now, window_s, relative):
    """(passed, median, band) of the return predicate by ROLLING_RULE; passed is None without samples."""
    median = rolling_levels(samples, now, window_s)
    if median is None:
        return None, None, None
    band = relative_tolerance(median, relative)
    passed = all(band[p][0] <= now_levels[p] - median[p] <= band[p][1] for p in band if p in now_levels)
    return passed, median, band


# ---------------------------------------------------------------------------------------------------------------

def read_jsonl(path):
    out = []
    for line in Path(path).read_text().splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def snapshot_times(values):
    """The snapshot times of the audited feature archive (features/archive.py casy), None without one."""
    path = values.get("features")
    if not path or not Path(path).exists():
        return None
    from features import archive
    return [float(t) for t in archive.load(path)["casy"]]


def v5_event_windows(values):
    """[(start, end)] of the event windows the v5 audit exempted (values.logs.sections.events.windows: the executed
    times of the events with their grace), or None when the audit holds none (dummy D1 run 2 of v6a: the windows of
    the plan gave 171 nginx_mismatch against the audit's 157, these give 157)."""
    try:
        windows = values["logs"]["sections"]["events"]["windows"]
    except (KeyError, TypeError):
        return None
    if type(windows) is not list or not all(type(w) in (list, tuple) and len(w) == 2 for w in windows):
        return None
    return [(float(a), float(b)) for a, b in windows]


def audit_session(p, session_dir, audit_path, executed_paths=(), v0_path=None, peers=()):
    session_dir = Path(session_dir)
    audit = json.loads(Path(audit_path).read_text())
    values = audit.get("values", audit)
    meta = json.loads((session_dir / "session.json").read_text())
    end = json.loads((session_dir / "end.json").read_text()) if (session_dir / "end.json").exists() else {}
    reasons = list(values.get("reasons") or [])
    classes = classify(reasons)
    horizon = p["analysis"]["horizon_s"]
    origin = end.get("measure_start_unix")
    measure_end = end.get("measure_end_unix")
    events = v5_event_windows(values)  # TIMEOUT_RULE: the windows the v5 audit exempted; the plan only without them.
    if events is None:
        events = [(origin + e["start_s"] - 1, origin + e["start_s"] + e["duration_s"] + p["events"]["grace_s"])
                  for e in meta.get("events") or []] if origin else []
    measure = (origin, measure_end) if origin and measure_end else None
    io, io_evidence = io_windows(session_dir, peers, p["v6"]["audit"]["zberac_io"], horizon, measure)
    timeouts = timeout_rule(classes, reasons, session_dir, meta["session_id"], events, io)
    retry = retry_check(session_dir / "traffic_requests.jsonl",
                        (p["v6"].get("V0") or {}).get("retry_5xx")) if is_v6(p) else None
    if retry:  # RETRY_RULE: a deviation of the generator is class C, never a refusal.
        classes["C"] += [f"generator: retry_5xx:{kind}" for kind, n in retry["deviations"].items() if n]
    executed = [row for path in executed_paths for row in read_jsonl(path)]
    windows = noise_windows(executed, meta["session_id"], horizon, measure)
    if v0_path and Path(v0_path).exists() and origin and measure_end:
        windows += bot_windows(read_jsonl(v0_path), origin, measure_end, horizon)
    windows += failure_windows(session_dir / "traffic_requests.jsonl", events, horizon, io) + io
    times = snapshot_times(values)
    labels = row_labels(times, windows) if times else None
    noise_rows = None if labels is None else sum(1 for row in labels if row)
    return {"schema": SCHEMA, "session_id": meta["session_id"], "session_dir": str(session_dir),
            "audit": str(audit_path), "v5_accepted": values.get("accepted"), "accepted": classes["accepted"],
            "classes": classes, "timeout_rule": timeouts, "retry_5xx": retry, "zberac_io": io_evidence, "dropped_trials": dropped_trials(classes["B"], meta),
            "windows": sorted(windows, key=lambda w: w["start_unix"]),
            "window_counts": {k: sum(w["kind"] == k for w in windows) for k in sorted({w["kind"] for w in windows})},
            "rows": None if labels is None else {"total": len(labels), "labelled": noise_rows},
            "measure_start_unix": origin, "measure_end_unix": measure_end}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--protocol", type=Path, required=True)
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("classify")
    c.add_argument("--session", type=Path, required=True)
    c.add_argument("--audit", type=Path, required=True)
    c.add_argument("--executed", type=Path, action="append", default=[])
    c.add_argument("--v0", type=Path)
    c.add_argument("--peer", type=Path, action="append", default=[],
                   help="a session directory of another collector of the host (ZBERAC_IO_RULE)")
    c.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    p = json.loads(a.protocol.read_text())
    result = audit_session(p, a.session, a.audit, a.executed, a.v0, a.peer)
    with a.out.open("x") as out:
        json.dump(result, out, indent=1, sort_keys=True)
        out.write("\n")
    print(json.dumps({k: result[k] for k in ("session_id", "v5_accepted", "accepted", "window_counts")}
                     | {"A": len(result["classes"]["A"]), "B": len(result["classes"]["B"]),
                        "C": len(result["classes"]["C"]), "unclassified": result["classes"]["unclassified"]}))
    return 0 if result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
