"""Protocol v6 noise plan (scripts/sum_v6.py PLAN_RULE and EXEC_RULE): determinism for a seed, the protected windows
around events and controls, the gap between V2/V3 steps, the scale of D2 and the executor's stop after any start."""
import json
import threading
from pathlib import Path

import pytest

from scripts import sum_v6

ROOT = Path(__file__).resolve().parents[2]


def protocol():
    return json.loads((ROOT / "config/dummy-v6.json").read_text())


def sessions(n=3, events=True):
    out = []
    for i in range(n):
        for vm in ("v6a", "v6b"):
            out.append({"id": f"s{i}-{vm}", "vm": vm, "length_s": 3600,
                        "events": [{"type": "restart_databazy", "start_s": 900, "duration_s": 240},
                                   {"type": "zamok_tabulky", "start_s": 2400, "duration_s": 300}] if events else [],
                        "controls": [{"kind": "kontrola_wx_memfd", "start_s": 1700, "duration_s": 180}] if events else []})
    return out


def test_the_config_of_the_dummy_test_drives_the_noise_layers():
    assert sum_v6.v6_problems(protocol()) == []


def test_the_same_seed_gives_the_same_plan_byte_for_byte(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    sum_v6.write_plan(a, sum_v6.plan_test(protocol(), sessions()))
    sum_v6.write_plan(b, sum_v6.plan_test(protocol(), sessions()))
    assert a.read_bytes() == b.read_bytes()
    assert sum_v6.read_plan(a)["steps"]


def test_another_seed_gives_another_plan():
    p = protocol()
    other = json.loads(json.dumps(p))
    other["v6"]["seed"] += 1
    first = [(s["type"], s["t_s"]) for s in sum_v6.plan_test(p, sessions())["steps"]]
    second = [(s["type"], s["t_s"]) for s in sum_v6.plan_test(other, sessions())["steps"]]
    assert first != second


def test_no_v2_or_v3_step_touches_a_protected_window():
    p = protocol()
    before, after = p["v6"]["exclusion_s"]
    plan = sum_v6.plan_test(p, sessions(n=5) * 1, {"V2": 4, "V3": 4})
    by_id = {s["id"]: s for s in sessions(n=5)}
    windowed = [s for s in plan["steps"] if s["layer"] in sum_v6.WINDOWED]
    assert windowed
    for step in windowed:
        session = by_id[step["session"]]
        for item in session["events"] + session["controls"]:
            low, high = item["start_s"] - before, item["start_s"] + item["duration_s"] + after
            assert step["t_s"] + step["duration_s"] <= low or step["t_s"] >= high, (step, item)
    assert any("protected window" in d["reason"] for d in plan["dropped"])


def test_v2_and_v3_steps_of_one_vm_keep_the_minimal_gap():
    p = protocol()
    plan = sum_v6.plan_test(p, sessions(n=4, events=False), {"V2": 6, "V3": 6})
    for session in {s["session"] for s in plan["steps"]}:
        steps = sorted((s for s in plan["steps"] if s["session"] == session and s["layer"] in sum_v6.WINDOWED),
                       key=lambda s: s["t_s"])
        for first, second in zip(steps, steps[1:]):
            assert second["t_s"] - (first["t_s"] + first["duration_s"]) >= p["v6"]["min_gap_s"]
    assert any("min_gap_s" in d["reason"] for d in plan["dropped"])


def test_every_step_ends_inside_its_session_and_host_steps_run_with_the_first_vm():
    p = protocol()
    plan = sum_v6.plan_test(p, sessions(n=6), {"H": 2})
    assert all(s["t_s"] + s["duration_s"] <= 3600 for s in plan["steps"])
    host = [s for s in plan["steps"] if s["layer"] == "H"]
    assert host and {s["vm"] for s in host} == {p["vms"][0]["name"]}
    assert {s["type"] for s in host} <= set(sum_v6.TYPES["H"])


def test_the_scale_of_d2_raises_the_count_of_its_layers():
    p = protocol()
    nominal = sum_v6.plan_test(p, sessions(n=6, events=False))["header"]["counts"]
    double = sum_v6.plan_test(p, sessions(n=6, events=False), {"V3": 2, "H": 2})
    assert double["header"]["counts"]["H"] > nominal["H"]
    assert double["header"]["scale"] == {"V3": 2, "H": 2}
    # V3 raises its candidates; the gap rule keeps the kept steps below twice.
    v3 = sum(d["layer"] == "V3" for d in double["dropped"]) + double["header"]["counts"]["V3"]
    assert v3 > nominal["V3"]


def test_the_deck_balances_the_types_of_a_layer():
    p = protocol()
    plan = sum_v6.plan_test(p, sessions(n=10, events=False), {"V3": 3})
    drawn = [s["type"] for s in plan["steps"] + plan["dropped"] if s["layer"] == "V3" and s["vm"] == "v6a"]
    counts = {t: drawn.count(t) for t in sum_v6.TYPES["V3"]}
    assert max(counts.values()) - min(counts.values()) <= 1


@pytest.mark.parametrize("text, problem", [("V3=x", "invalid scale"), ("V9=2", "invalid scale")])
def test_an_invalid_scale_is_refused(text, problem):
    with pytest.raises(ValueError, match=problem):
        sum_v6.parse_scale(text)


def test_a_protocol_without_v6_or_with_a_wrong_type_list_is_refused():
    p = protocol()
    assert sum_v6.v6_problems({k: v for k, v in p.items() if k != "v6"}) == ["protocol has no v6 section"]
    broken = json.loads(json.dumps(p))
    del broken["v6"]["V3"]["types"]["plny_disk"]
    assert any("V3.types" in x for x in sum_v6.v6_problems(broken))
    with pytest.raises(ValueError, match="V3.types"):
        sum_v6.plan_test(broken, sessions())


class FakeSteps:
    def __init__(self, fail_start=False):
        self.calls, self.fail_start = [], fail_start

    def ssh_diag_start(self, s):
        self.calls.append("start")
        if self.fail_start:
            raise RuntimeError("guest agent gone")
        return 0, {"x": 1}, True

    def ssh_diag_stop(self, s):
        self.calls.append("stop")
        return 0, {"y": 2}, True


class Clock:
    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += max(seconds, 0.01)


STEP = {"id": "s0-v6a:00", "session": "s0-v6a", "vm": "v6a", "layer": "V2", "type": "ssh_diag", "t_s": 10.0,
        "duration_s": 60.0, "params": {}}


def test_the_executor_runs_start_and_stop_on_time_and_records_the_effect(tmp_path):
    clock, steps, out = Clock(), FakeSteps(), tmp_path / "sum_vykonany.jsonl"
    row = sum_v6.execute_step(steps, STEP, 1000.0, out, clock=clock.time, sleep=clock.sleep)
    assert steps.calls == ["start", "stop"]
    assert row["start_unix"] >= 1010 and row["stop_unix"] >= 1070 and row["effect"] is True
    assert json.loads(out.read_text())["evidence_start"] == {"x": 1}


def test_the_stop_runs_after_a_failed_start_and_the_step_has_no_effect(tmp_path):
    clock, steps, out = Clock(), FakeSteps(fail_start=True), tmp_path / "sum_vykonany.jsonl"
    row = sum_v6.execute_step(steps, STEP, 1000.0, out, clock=clock.time, sleep=clock.sleep)
    assert steps.calls == ["start", "stop"]
    assert row["effect"] is False and "guest agent gone" in row["evidence_start"]["exception"]


def test_a_halt_before_the_start_records_a_step_not_executed(tmp_path):
    halt = threading.Event()
    halt.set()
    clock, steps, out = Clock(), FakeSteps(), tmp_path / "sum_vykonany.jsonl"
    sum_v6.execute_step(steps, STEP, 1000.0, out, clock=clock.time, sleep=clock.sleep, halt=halt)
    assert steps.calls == [] and json.loads(out.read_text())["executed"] is False


def test_every_ssh_diag_script_parses_in_bash():
    import subprocess

    class Recorder:
        def __init__(self):
            self.scripts = []

        def ssh(self, command, timeout=0):
            self.scripts.append(command)
            return 0, "### x", ""

    target = Recorder()
    steps = sum_v6.Steps(target)
    step = dict(STEP, params={"commands": sum_v6.SSH_DIAG, "tail_s": 60})
    steps.ssh_diag_start(step)
    for script in target.scripts:
        assert subprocess.run(["bash", "-n", "-c", script], capture_output=True).returncode == 0, script


def test_a_protocol_without_the_zberac_io_rule_is_refused():
    broken = json.loads(json.dumps(protocol()))
    del broken["v6"]["audit"]["zberac_io"]["min_s"]
    assert "v6.audit.zberac_io lacks util_pct, before_s, after_s or min_s" in sum_v6.v6_problems(broken)


@pytest.mark.parametrize("change", [{"max": 4}, {"backoff_s": [0.5, 1.0, 3.0]}, {"backoff_s": [0.2, 1.0, 2.0]},
                                    {"backoff_s": [0.5, 1.0]}])
def test_a_retry_rule_outside_the_leads_bounds_is_refused(change):
    """RETRY_RULE (the lead's note of 2026-12-24T22:56:06Z): at most 3 retries per step, each back-off in [0.5, 2] s."""
    broken = json.loads(json.dumps(protocol()))
    broken["v6"]["V0"]["retry_5xx"].update(change)
    assert "v6.V0.retry_5xx needs max 0..3 and a back-off in [0.5, 2] s per retry (RETRY_RULE)" in \
        sum_v6.v6_problems(broken)


def test_an_executor_runs_its_vm_steps_with_or_without_h_or_only_h():
    """HOST_RULE: --only-host takes the H steps of the session alone; the VM's own executor then runs without them."""
    steps = [{"session": "s", "vm": "v6a", "layer": layer, "id": layer} for layer in ("V2", "V3", "H")] + [
        {"session": "s", "vm": "v6b", "layer": "V3", "id": "other vm"},
        {"session": "t", "vm": "v6a", "layer": "H", "id": "other session"}]
    ids = lambda **kw: [x["id"] for x in sum_v6.selected_steps(steps, "s", "v6a", **kw)]  # noqa: E731
    assert ids() == ["V2", "V3"]
    assert ids(host_steps=True) == ["V2", "V3", "H"]
    assert ids(only_host=True) == ["H"]
