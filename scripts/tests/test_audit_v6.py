"""Protocol v6 audit classes (scripts/audit_v6.py CLASS_RULE, UNKNOWN_RULE, IDENTITY_RULE, ROLLING_RULE, LABEL_RULE)."""
import json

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
    assert evidence["nginx_mismatch"] == {"reported": 1, "recounted": 1, "client_timeouts": 1, "applied": True}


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
    assert evidence["nginx_mismatch"] == {"reported": 5, "recounted": 1, "client_timeouts": 1, "applied": False}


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
