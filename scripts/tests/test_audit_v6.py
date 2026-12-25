"""Protocol v6 audit classes (scripts/audit_v6.py CLASS_RULE, UNKNOWN_RULE, IDENTITY_RULE, ROLLING_RULE, LABEL_RULE,
TIMEOUT_RULE, ZBERAC_IO_RULE)."""
import json
from pathlib import Path

import pytest

from scripts import audit_v6


@pytest.mark.parametrize("reason, cls", [
    ("protocol hash mismatch", "A"),
    ("collector cycle exceeded period", "A"),
    ("read errors/fill/missed slots: 000123.vmicd", "A"),
    ("image checksum mismatch: 000001.vmicd", "A"),
    ("sidecar VM identity differs from session", "A"),
    ("timing:gap 7.9 s between 41 and 42", "A"),
    ("coverage: 580 of 720 scored rows under the gate 590", "A"),
    ("logs: torn_evidence:nginx", "A"),
    ("logs: guest_identity_changed", "A"),
    ("incomplete capture or changed guest identity", "A"),
    ("logs: event_without_effect:restart_databazy", "B"),
    ("logs: event_not_started:zamok_tabulky", "B"),
    ("logs: control_without_effect:kontrola_wx_memfd", "B"),
    ("logs: negative_with_property:kontrola_wx_memfd", "B"),
    ("logs: request_failed:abc-01-00000042", "C"),
    ("logs: nginx_unknown_request:-", "C"),
    ("logs: service_restarted_outside_event:hyptcn-lab@worker", "C"),
    ("logs: journal_error_or_loss:Suppressed 1200 messages", "C"),
    ("logs: qemu_swap", "C"),
    ("collector cycle time above the audit bound", "C"),
    ("cycle start later than the audit bound", "C"),
    ("collector waited for queue memory: 000400.vmicd", "C"),
    ("periodicity: 4 equal spacings", "C"),
    ("guest packages or timers changed during capture: -nginx 1.22.1-9 ; +nginx 1.22.1-9+deb12u1", "C"),
])
def test_every_reason_of_the_v5_audit_has_its_class(reason, cls):
    assert audit_v6.classify_reason(reason) == (cls, False)


def test_an_unknown_reason_is_class_a_and_listed_as_unclassified():
    result = audit_v6.classify(["logs: something_new:x", "logs: request_failed:r"])
    assert result["A"] == ["logs: something_new:x"] and result["unclassified"] == ["logs: something_new:x"]
    assert result["accepted"] is False


def test_class_c_never_refuses_and_class_a_always_does():
    c_only = audit_v6.classify(["logs: request_failed:r", "collector cycle time above the audit bound"])
    assert c_only["accepted"] is True and len(c_only["C"]) == 2
    with_a = audit_v6.classify(["logs: request_failed:r", "collector cycle exceeded period"])
    assert with_a["accepted"] is False


def test_class_b_drops_the_named_event_only():
    session = {"events": [{"type": "restart_databazy", "start_s": 900}, {"type": "zamok_tabulky", "start_s": 2400}]}
    dropped = audit_v6.dropped_trials(["logs: event_without_effect:restart_databazy"], session)
    assert dropped == [{"trial": "event", "name": "restart_databazy", "start_s": 900}]


IDENTITY = {"kernel": "6.1.0-42-cloud-amd64", "boot_id": "b", "machine_id": "m",
            "stack_manifest": ["a" * 64 + "  /opt/hyptcn-lab/services.py", "nginx\t1.22.1-9", "postgresql\t15+248",
                               "python3\t3.11.2-1+b1", "python3-psycopg2\t2.9.5-1+b1", "timers: x.timer y.timer"]}


def test_a_security_update_of_a_package_is_the_same_guest_in_v6_only():
    after = dict(IDENTITY, stack_manifest=[line.replace("1.22.1-9", "1.22.1-9+deb12u1")
                                           for line in IDENTITY["stack_manifest"]])
    assert audit_v6.same_guest({"v6": {}}, IDENTITY, after) is True
    assert audit_v6.same_guest({}, IDENTITY, after) is False
    assert audit_v6.identity_drift(IDENTITY, after) == [("-", "nginx\t1.22.1-9"), ("+", "nginx\t1.22.1-9+deb12u1")]


@pytest.mark.parametrize("change", [{"boot_id": "other"}, {"kernel": "6.1.0-43-cloud-amd64"},
                                    {"stack_manifest": ["b" * 64 + "  /opt/hyptcn-lab/services.py"]}])
def test_a_reboot_a_kernel_or_a_lab_file_is_another_guest_in_v6_too(change):
    assert audit_v6.same_guest({"v6": {}}, IDENTITY, dict(IDENTITY, **change)) is False


def test_the_return_predicate_follows_the_rolling_median():
    samples = [(t, {"processes": 150 + t // 60, "MemAvailable_kb": 1_200_000 - 1000 * (t // 60)}) for t in range(0, 600, 60)]
    passed, median, band = audit_v6.predicate({"processes": 160, "MemAvailable_kb": 1_195_000}, samples, 600, 600,
                                              {"processes": 0.15, "MemAvailable_kb": 0.1})
    assert passed is True and median["processes"] == 154.5 and band["processes"] == [-23.175, 23.175]
    # A drift that a fixed band around levels_before (processes [-3, 5]) refuses is inside the relative band.
    passed, _, _ = audit_v6.predicate({"processes": 200, "MemAvailable_kb": 1_195_000}, samples, 600, 600,
                                      {"processes": 0.15, "MemAvailable_kb": 0.1})
    assert passed is False
    assert audit_v6.predicate({"processes": 1}, [], 600, 600, {"processes": 0.1}) == (None, None, None)


def test_samples_older_than_the_window_do_not_count():
    samples = [(0, {"processes": 100}), (700, {"processes": 200}), (750, {"processes": 210})]
    assert audit_v6.rolling_levels(samples, 800, 600) == {"processes": 205}


def test_labels_hold_the_rows_inside_a_window_and_its_horizon():
    windows = audit_v6.noise_windows([{"session": "s", "executed": True, "layer": "V3", "type": "plny_disk",
                                       "id": "s:00", "start_unix": 100, "end_unix": 220, "effect": True},
                                      {"session": "other", "executed": True, "layer": "V2", "type": "deploy",
                                       "id": "o:00", "start_unix": 0, "end_unix": 999}], "s", 180)
    assert audit_v6.row_labels([50, 100, 300, 400, 401], windows) == [[], ["plny_disk"], ["plny_disk"],
                                                                       ["plny_disk"], []]


def test_bot_requests_close_together_form_one_burst_and_a_single_bot_labels_nothing():
    rows = [{"kind": "bot", "t_unix": t} for t in (10, 12, 13, 14, 15, 100)] + [{"kind": "health", "t_unix": 11}]
    windows = audit_v6.bot_windows(rows, 0, 200, 0)
    assert [(w["kind"], w["requests"]) for w in windows] == [("bot_burst", 5)]


def test_a_control_of_a_v6_protocol_starts_against_the_rolling_median(monkeypatch):
    import json
    from pathlib import Path
    from scripts import collection
    p = json.loads((Path(__file__).resolve().parents[2] / "config/dummy-v6.json").read_text())
    now = [1000.0]
    levels = iter([{"processes": 150, "MemAvailable_kb": 1_000_000}, {"processes": 160, "MemAvailable_kb": 990_000},
                   {"processes": 170, "MemAvailable_kb": 980_000}])
    monkeypatch.setattr(collection, "lab_json", lambda p, *args, **kw: next(levels))
    controls = collection.Controls(p, [], lambda *a, **k: None, levels={"processes": 120, "MemAvailable_kb": 1_100_000},
                                   clock=lambda: now[0])
    for t in (1000.0, 1030.0, 1060.0, 1120.0):  # 1030 comes before LEVEL_SAMPLE_S: no sample.
        now[0] = t
        controls.sample(t)
    now[0] = 1180.0  # The window ends before the start: a sample taken at the start itself does not count.
    record = {}
    start, band = controls.start_levels(record)
    assert start == {"processes": 160, "MemAvailable_kb": 990_000}
    assert band == {"processes": [-24.0, 24.0], "MemAvailable_kb": [-99000.0, 99000.0]}
    assert record["baseline_v6"]["samples"] == 3


def test_a_control_of_v5_keeps_levels_before_and_the_fixed_baseline():
    import json
    from pathlib import Path
    from scripts import collection
    p = json.loads((Path(__file__).resolve().parents[2] / "config/collection-v5.json").read_text())
    controls = collection.Controls(p, [], lambda *a, **k: None, levels={"processes": 120})
    assert controls.start_levels({}) == ({"processes": 120}, p["controls"]["baseline"])


def test_a_host_step_labels_every_session_it_overlaps_and_a_guest_step_only_its_own():
    rows = [{"session": "a1", "executed": True, "layer": "H", "type": "zaloha_vm", "id": "a1:00",
             "start_unix": 100, "end_unix": 200},
            {"session": "a1", "executed": True, "layer": "V3", "type": "plny_disk", "id": "a1:01",
             "start_unix": 100, "end_unix": 200},
            {"session": "a0", "executed": True, "layer": "H", "type": "archivator_presun", "id": "a0:x",
             "start_unix": 0, "end_unix": 5}]
    kinds = [w["kind"] for w in audit_v6.noise_windows(rows, "b1", 10, (50, 3650))]
    assert kinds == ["zaloha_vm"]
    # The archiver of a0 runs after a0's measurement: it labels a0 neither.
    assert [w["kind"] for w in audit_v6.noise_windows(rows, "a0", 10, (50, 3650))] == ["zaloha_vm"]


def timeout_session(tmp_path, rows, nginx):
    """A session directory with the client records and the nginx segment TIMEOUT_RULE recounts."""
    import gzip
    (tmp_path / "guest").mkdir()
    (tmp_path / "traffic_requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in
                                                             [{"type": "header"}] + rows))
    with gzip.open(tmp_path / "guest" / "s-nginx-access.jsonl.gz", "wt") as out:
        out.write("".join(json.dumps(r) + "\n" for r in nginx))
    return tmp_path


def request(rid, outcome, status, t0="2026-12-24T17:16:00+00:00", t1="2026-12-24T17:16:10+00:00"):
    return {"type": "request", "rid": rid, "route": "/api/cart", "method": "POST", "status": status,
            "outcome": outcome, "t_start_utc": t0, "t_end_utc": t1}


def line(rid, status, msec):
    return {"rid": rid, "forwarded_rid": rid, "uri": "/api/cart", "method": "POST", "status": status, "msec": msec}


T0 = 1798132560.0  # 2026-12-24T17:16:00Z


def test_nginx_mismatches_of_client_timeouts_only_are_class_c(tmp_path):
    session = timeout_session(tmp_path, [request("r1", "timeout", None), request("r2", "ok", 200)],
                              [line("r1", 499, T0 + 11.5), line("r2", 200, T0 + 0.2)])
    reasons = ["logs: nginx_mismatch:r1", "logs: nginx_timestamp:r1", "logs: request_failed:r1"]
    classes = audit_v6.classify(reasons)
    evidence = audit_v6.timeout_rule(classes, reasons, session, "s", [])
    assert classes["accepted"] and classes["A"] == [] and classes["unclassified"] == []
    assert evidence["nginx_mismatch"] == {"reported": 1, "recounted": 1, "client_timeouts": 1, "applied": True,
                                          "in_zberac_io": 0, "outside_zberac_io": 1}


def test_a_mismatch_of_an_answered_request_keeps_class_a(tmp_path):
    session = timeout_session(tmp_path, [request("r1", "timeout", None), request("r2", "ok", 200)],
                              [line("r1", 499, T0 + 10.6), line("r2", 500, T0 + 0.2)])
    reasons = ["logs: nginx_mismatch:r1", "logs: nginx_mismatch:r2"]
    classes = audit_v6.classify(reasons)
    evidence = audit_v6.timeout_rule(classes, reasons, session, "s", [])
    assert not classes["accepted"] and len(classes["unclassified"]) == 2
    assert evidence["nginx_mismatch"]["applied"] is False


def test_a_count_the_recount_does_not_reproduce_keeps_class_a(tmp_path):
    session = timeout_session(tmp_path, [request("r1", "timeout", None)], [line("r1", 499, T0 + 10.6)])
    reasons = ["logs: nginx_mismatch:r1", "logs: nginx_mismatch:more:4"]
    classes = audit_v6.classify(reasons)
    evidence = audit_v6.timeout_rule(classes, reasons, session, "s", [])
    assert not classes["accepted"]
    assert evidence["nginx_mismatch"] == {"reported": 5, "recounted": 1, "client_timeouts": 1, "applied": False,
                                          "in_zberac_io": 0, "outside_zberac_io": 1}


def test_a_missing_nginx_segment_keeps_class_a(tmp_path):
    (tmp_path / "traffic_requests.jsonl").write_text("")
    reasons = ["logs: nginx_timestamp:r1"]
    classes = audit_v6.classify(reasons)
    evidence = audit_v6.timeout_rule(classes, reasons, tmp_path, "s", [])
    assert not classes["accepted"] and "error" in evidence


def test_a_deliberate_client_error_answered_as_intended_is_no_failure_window(tmp_path):
    rows = [dict(request("r1", "http_error", 401), phase="measure", intended_status=401),
            dict(request("r2", "http_error", 504, "2026-12-24T17:20:00+00:00"), phase="measure", intended_status=None)]
    (tmp_path / "r.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    windows = audit_v6.failure_windows(tmp_path / "r.jsonl", [], 0)
    assert [(w["kind"], w["requests"]) for w in windows] == [("request_failed", 1)]


IO_RULE = {"util_pct": 90, "before_s": 5, "after_s": 120, "min_s": 5}


def sidecars(directory, fulls):
    """raw/ of a session with one collector sidecar per time; `fulls` are the times of full snapshots."""
    raw = directory / "raw"
    raw.mkdir(parents=True)
    for i, t in enumerate(fulls):
        (raw / f"{i:06d}.json").write_text(json.dumps({"schema": "vmicollect/1", "timestamp_unix": t,
                                                        "output": {"full": True}}))
    (raw / "000099.json").write_text(json.dumps({"schema": "vmicollect/1", "timestamp_unix": T0 + 5,
                                                  "output": {"full": False}}))


def monitor(directory, busy, start=T0 - 30, seconds=1200):
    """host_monitor.jsonl of a session whose disk sda is fully busy (and writes 100 MB/s) in the seconds `busy`."""
    from datetime import datetime, timezone
    rows = [{"type": "header", "paths": [str(directory)]}]
    io_ms = sectors = 0
    for i in range(seconds):
        t = start + i
        if any(a <= t < b for a, b in busy):
            io_ms, sectors = io_ms + 1000, sectors + 100e6 / 512
        rows.append({"type": "sample", "t_utc": datetime.fromtimestamp(t, timezone.utc).isoformat(),
                     "disks": {"sda": {"io_ms": io_ms, "sectors_written": sectors}}})
    (directory / "host_monitor.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


@pytest.fixture
def sda(monkeypatch):
    monkeypatch.setattr(audit_v6, "disk_of", lambda path: "sda")


def test_a_saturated_output_disk_after_a_full_snapshot_is_a_zberac_io_window(tmp_path, sda):
    own = tmp_path / "own"
    own.mkdir()
    sidecars(own, [T0])
    monitor(own, [(T0 + 1, T0 + 40), (T0 + 600, T0 + 640)])  # The second burst follows no full snapshot.
    windows, evidence = audit_v6.io_windows(own, [], IO_RULE, 60, (T0 - 30, T0 + 1170))
    assert [(w["kind"], w["busy_seconds"], w["full_snapshots_of"]) for w in windows] == [("zberac_io", 39, ["own"])]
    assert windows[0]["horizon_end_unix"] == windows[0]["end_unix"] + 60 and windows[0]["disk"] == "sda"
    assert evidence["sessions"]["own"] == {"source": "raw", "full_snapshots": 1, "disk": "sda"}


def test_a_busy_run_joined_before_the_snapshot_is_cut_to_begin_at_before_s(tmp_path, sda):
    """ZBERAC_IO_RULE, dummy D1 run 2: single busy seconds of the base load joined the run, which began 17 s before
    the full snapshot; the run is a window cut to begin before_s (5 s) before the snapshot."""
    own = tmp_path / "own"
    own.mkdir()
    sidecars(own, [T0])
    monitor(own, [(T0 - 17, T0 - 16), (T0 - 10, T0 - 9), (T0 - 3, T0 + 40)])
    windows, _ = audit_v6.io_windows(own, [], IO_RULE, 60, (T0 - 30, T0 + 1170))
    assert [(w["start_unix"], w["busy_seconds"]) for w in windows] == [(T0 - 3, 43)]
    assert windows[0]["start_unix"] >= T0 - IO_RULE["before_s"]


def test_a_busy_run_that_ends_before_the_snapshot_is_no_window(tmp_path, sda):
    own = tmp_path / "own"
    own.mkdir()
    sidecars(own, [T0])
    monitor(own, [(T0 - 60, T0 - 20)])
    assert audit_v6.io_windows(own, [], IO_RULE, 60, (T0 - 30, T0 + 1170))[0] == []


def test_the_event_windows_are_those_the_v5_audit_stored():
    """TIMEOUT_RULE, dummy D1 run 2 of v6a: the recount leaves out the windows of the executed events the v5 audit
    stored, not those of the plan (171 against the audit's 157 nginx_mismatch); without them there are none."""
    values = {"logs": {"sections": {"events": {"windows": [[10, 20.5], [30, 40]]}}}}
    assert audit_v6.v5_event_windows(values) == [(10.0, 20.5), (30.0, 40.0)]
    assert audit_v6.v5_event_windows({"logs": {"sections": {}}}) is None
    assert audit_v6.v5_event_windows({"logs": {"sections": {"events": {"windows": [[1, 2, 3]]}}}}) is None


def test_audit_session_gives_timeout_rule_the_stored_windows(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(audit_v6, "timeout_rule", lambda classes, reasons, d, sid, events, io=(): seen.append(events) or {})
    (tmp_path / "session.json").write_text(json.dumps({"session_id": "s", "events": [{"start_s": 1, "duration_s": 1}]}))
    (tmp_path / "end.json").write_text(json.dumps({"measure_start_unix": 1000.0, "measure_end_unix": 2000.0}))
    (tmp_path / "audit.json").write_text(json.dumps({"values": {"reasons": [], "accepted": True, "logs": {
        "sections": {"events": {"windows": [[1500, 1600]]}}}}}))
    p = {"analysis": {"horizon_s": 10}, "events": {"grace_s": 60},
         "v6": {"audit": {"zberac_io": {"util_pct": 90, "before_s": 5, "after_s": 120, "min_s": 5}}}}
    audit_v6.audit_session(p, tmp_path, tmp_path / "audit.json")
    assert seen == [[(1500.0, 1600.0)]]


def test_each_collector_is_judged_on_the_disk_of_its_own_output(tmp_path, monkeypatch):
    own, peer = tmp_path / "own", tmp_path / "peer"
    for d in (own, peer):
        d.mkdir()
    monkeypatch.setattr(audit_v6, "disk_of", lambda path: "sdb" if Path(path).name == "peer" else "sda")
    sidecars(own, [T0])
    sidecars(peer, [T0 + 600])
    monitor(own, [(T0 + 601, T0 + 630)])  # Only sda (the own output's disk) is busy, after the peer's full snapshot.
    assert audit_v6.io_windows(own, [peer], IO_RULE, 0, None)[0] == []


def test_a_full_snapshot_of_a_peer_collector_opens_a_window_too(tmp_path, sda):
    own, peer, gone = tmp_path / "own", tmp_path / "peer", tmp_path / "gone"
    for d in (own, peer, gone):
        d.mkdir()
    sidecars(own, [])
    sidecars(peer, [T0 + 600])
    monitor(own, [(T0 + 601, T0 + 630)])
    windows, evidence = audit_v6.io_windows(own, [peer, gone], IO_RULE, 0, None)
    assert [w["full_snapshots_of"] for w in windows] == [["peer"]]
    assert evidence["sessions"]["gone"] == {"source": None, "full_snapshots": 0}


def test_a_short_burst_after_a_full_snapshot_is_no_window(tmp_path, sda):
    sidecars(tmp_path, [T0])
    monitor(tmp_path, [(T0 + 1, T0 + 4)])
    assert audit_v6.io_windows(tmp_path, [], IO_RULE, 0, None)[0] == []


def test_failures_inside_a_zberac_io_window_count_there_and_make_no_request_failed_window(tmp_path):
    rows = [dict(request("r1", "timeout", None, "2026-12-24T17:15:55+00:00", "2026-12-24T17:16:05+00:00"),
                 phase="measure"),
            dict(request("r2", "http_error", 504, "2026-12-24T17:30:00+00:00", "2026-12-24T17:30:01+00:00"),
                 phase="measure")]
    (tmp_path / "r.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    io = [{"kind": "zberac_io", "start_unix": T0, "end_unix": T0 + 40, "failed_requests": 0}]
    windows = audit_v6.failure_windows(tmp_path / "r.jsonl", [], 0, io)
    assert [(w["kind"], w["requests"]) for w in windows] == [("request_failed", 1)] and io[0]["failed_requests"] == 1


def test_timeouts_are_counted_inside_and_outside_the_zberac_io_windows(tmp_path):
    session = timeout_session(tmp_path, [request("r1", "timeout", None),
                                         request("r2", "timeout", None, "2026-12-24T17:40:00+00:00",
                                                 "2026-12-24T17:40:10+00:00")],
                              [line("r1", 499, T0 + 11.5), line("r2", 499, T0 + 1500)])
    reasons = ["logs: nginx_mismatch:r1", "logs: nginx_mismatch:r2"]
    classes = audit_v6.classify(reasons)
    io = [{"kind": "zberac_io", "start_unix": T0 + 2, "end_unix": T0 + 40}]
    evidence = audit_v6.timeout_rule(classes, reasons, session, "s", [], io)
    assert classes["accepted"]
    assert (evidence["nginx_mismatch"]["in_zberac_io"], evidence["nginx_mismatch"]["outside_zberac_io"]) == (1, 1)


RULE = {"max": 3, "backoff_s": [0.5, 1.0, 2.0]}


def tries(rid, statuses, gaps, start=100.0, intended=None):
    """The request records of one step and its retries: statuses per try, the gap before each retry."""
    out, t = [], start
    for k, status in enumerate(statuses):
        if k:
            t += gaps[k - 1]
        outcome = "ok" if status == 200 else "timeout" if status is None else "http_error"
        out.append({"type": "request", "rid": rid + (f"-r{k}" if k else ""), "status": status, "outcome": outcome,
                    "intended_status": intended, "t_start_mono": round(t, 6), "t_end_mono": round(t + .01, 6),
                    **({"retry": k} if k else {})})
        t += .01
    return out


def retry_log(tmp_path, rows):
    path = tmp_path / "traffic_requests.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in [{"type": "header"}] + rows))
    return path


def test_retries_after_a_5xx_with_their_back_offs_pass_and_are_counted(tmp_path):
    """RETRY_RULE: three retries of a 502 after 0.5, 1 and 2 s plus the generator's delay, one retry that got its 200,
    and a step without retry; the share of the retries in every request."""
    rows = (tries("u1-0001", [502, 502, 502, 502], [.5, 1.3, 2.9]) + tries("u2-0001", [503, 200], [.6])
            + tries("u3-0001", [200], []))
    found = audit_v6.retry_check(retry_log(tmp_path, rows), RULE)
    assert (found["requests"], found["retries"], found["steps_retried"]) == (7, 4, 2)
    assert found["share"] == round(4 / 7, 6) and found["steps_by_retries"] == {"1": 1, "3": 1}
    assert not any(found["deviations"].values()) and found["gap_s"]["3"]["bound"] == [2.0, 3.0]


@pytest.mark.parametrize("rows, kind", [
    (tries("u1-0001", [502] * 5, [.5, 1, 2, 2]), "over_max"),
    (tries("u1-0001", [404, 404], [.5], intended=None), "after_no_5xx"),
    (tries("u1-0001", [503, 503], [.5], intended=503), "after_no_5xx"),
    (tries("u1-0001", [200, 200], [.5]), "previous_missing"),
    (tries("u1-0001", [502, 502], [.3]), "backoff"),
    (tries("u1-0001", [502, 502], [1.6]), "backoff"),
])
def test_a_retry_the_rule_does_not_admit_is_a_deviation_of_its_kind(tmp_path, rows, kind):
    """RETRY_RULE: more retries than max, a retry after a 4xx or an intended 5xx, after an answered try (2xx) or
    outside its back-off plus RETRY_LAG_S is a deviation of its kind."""
    found = audit_v6.retry_check(retry_log(tmp_path, rows), RULE)
    assert found["deviations"][kind] >= 1 and found["examples"][0]["kind"] == kind


def test_a_retry_after_a_timeout_is_admitted(tmp_path):
    """RETRY_RULE: the lead's note admits a retry after a timeout too (the generator retries only 5xx)."""
    found = audit_v6.retry_check(retry_log(tmp_path, tries("u1-0001", [None, 200], [.7])), RULE)
    assert not any(found["deviations"].values())


def test_a_deviation_of_the_retries_is_class_c_and_never_refuses(tmp_path):
    """RETRY_RULE in audit_session: a retry 0.3 s after its 502 (back-off 0.5 s) is the class C reason
    "generator: retry_5xx:backoff"; the session stays accepted and carries the evidence."""
    retry_log(tmp_path, tries("u1-0001", [502, 502], [.3]))
    (tmp_path / "session.json").write_text(json.dumps({"session_id": "s", "events": []}))
    (tmp_path / "audit.json").write_text(json.dumps({"values": {"reasons": [], "accepted": True}}))
    p = {"analysis": {"horizon_s": 10}, "events": {"grace_s": 0},
         "v6": {"V0": {"retry_5xx": RULE},
                "audit": {"zberac_io": {"util_pct": 90, "before_s": 5, "after_s": 120, "min_s": 5}}}}
    result = audit_v6.audit_session(p, tmp_path, tmp_path / "audit.json")
    assert result["classes"]["C"] == ["generator: retry_5xx:backoff"] and result["accepted"]
    assert (result["retry_5xx"]["retries"], result["retry_5xx"]["deviations"]["backoff"]) == (1, 1)


def test_without_a_rule_or_a_log_there_is_no_retry_evidence(tmp_path):
    assert audit_v6.retry_check(tmp_path / "missing.jsonl", RULE) is None
    assert audit_v6.retry_check(retry_log(tmp_path, []), None) is None
