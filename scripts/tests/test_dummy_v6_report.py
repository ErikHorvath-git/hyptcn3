"""The report of the dummy tests of protocol v6 (skuska/dummy_v6_report.py WINDOWS_RULE, SIZE_RULE, ks)."""
import json

from skuska import dummy_v6_report

P = {"v6": {"exclusion_s": [180, 180]}}
O = 1000.0


def step(i, layer, start_s, end_s, executed=True):
    return {"id": f"s:{i:02d}", "session": "s", "layer": layer, "type": "deploy", "executed": executed,
            "start_unix": O + start_s, "end_unix": O + end_s}


def test_a_v2_or_v3_step_inside_a_protected_window_is_a_violation(tmp_path):
    (tmp_path / "sessions.json").write_text(json.dumps([
        {"id": "s", "events": [{"type": "zamok_tabulky", "start_s": 900, "duration_s": 200}],
         "controls": [{"kind": "kontrola_wx_memfd", "start_s": 2000, "duration_s": 120}]}]))
    rows = [{"kind": "origin", "session": "s", "origin_unix": O}, step(0, "V2", 100, 300), step(1, "V3", 1250, 1300),
            step(2, "V3", 1750, 1830), step(3, "H", 950, 1000), step(4, "V2", 1000, 1100, executed=False)]
    (tmp_path / "sum_vykonany_v6a.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    out = dummy_v6_report.windows_check([tmp_path], P)
    assert (out["events_planned"], out["controls_planned"], out["v2v3_executed"]) == (1, 1, 3)
    assert [(v["step"], v["window_s"]) for v in out["violations"]] == [("s:01", [720.0, 1280.0]),
                                                                       ("s:02", [1820.0, 2300.0])]


def test_the_zberac_io_windows_and_the_dropped_trials_are_summed_per_session(tmp_path):
    (tmp_path / "sessions.json").write_text(json.dumps([{"id": "s", "events": [{"start_s": 1, "duration_s": 1}]}]))
    (tmp_path / "v6a" / "s").mkdir(parents=True)
    (tmp_path / "v6a" / "s" / "audit_v6.json").write_text(json.dumps({
        "session_id": "s", "dropped_trials": [{"trial": "event", "name": "x", "start_s": 1}],
        "windows": [{"kind": "zberac_io", "busy_seconds": 57, "failed_requests": 140}, {"kind": "deploy"}],
        "timeout_rule": {"nginx_mismatch": {"in_zberac_io": 30, "outside_zberac_io": 0}}}))
    out = dummy_v6_report.windows_check([tmp_path], P)
    assert out["events_dropped"] == 1 and out["zberac_io"]["s"] == {
        "windows": 1, "busy_seconds": 57, "failed_requests": 140, "timeouts_in_out": {"nginx_mismatch": [30, 0]}}
    assert out["retry_5xx"]["s"] is None  # An audit before RETRY_RULE has no retry evidence.


def test_the_retries_of_v0_are_reported_per_session(tmp_path):
    """RETRY_RULE in the report: requests, retries, their share and the deviations of each audited session."""
    (tmp_path / "sessions.json").write_text(json.dumps([{"id": "s", "events": []}]))
    (tmp_path / "v6a" / "s").mkdir(parents=True)
    retry = {"requests": 556817, "retries": 93642, "share": .168174, "steps_retried": 31338,
             "deviations": {"over_max": 0, "previous_missing": 0, "after_no_5xx": 0, "backoff": 0}}
    (tmp_path / "v6a" / "s" / "audit_v6.json").write_text(json.dumps({
        "session_id": "s", "dropped_trials": [], "windows": [], "retry_5xx": retry}))
    out = dummy_v6_report.windows_check([tmp_path], P)
    assert out["retry_5xx"]["s"] == {k: retry[k] for k in ("requests", "retries", "share", "deviations")}



def test_the_windows_are_read_from_the_named_audit(tmp_path):
    """A later classification (--audit-name) is the one counted, not the driver's audit_v6.json beside it."""
    (tmp_path / "sessions.json").write_text(json.dumps([{"id": "s", "events": []}]))
    (tmp_path / "v6a" / "s").mkdir(parents=True)
    io = {"kind": "zberac_io", "busy_seconds": 186, "failed_requests": 3}
    for name, windows in (("audit_v6.json", []), ("audit_v6_r2.json", [io])):
        (tmp_path / "v6a" / "s" / name).write_text(json.dumps({
            "session_id": "s", "dropped_trials": [], "windows": windows, "retry_5xx": None}))
    out = dummy_v6_report.windows_check([tmp_path], P, "audit_v6_r2.json")
    assert out["zberac_io"]["s"]["windows"] == 1 and out["zberac_io"]["s"]["busy_seconds"] == 186

def test_ks_is_the_largest_ecdf_difference():
    assert dummy_v6_report.ks([0, 1, 2], [0, 1, 2]) == 0
    assert dummy_v6_report.ks([0, 0], [1, 1]) == 1
    assert dummy_v6_report.ks([], [1]) is None
