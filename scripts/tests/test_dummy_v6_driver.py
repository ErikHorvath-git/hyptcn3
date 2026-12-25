"""The dummy driver of protocol v6 (skuska/dummy_v6.py): the sessions of a test, their events, the plan and the
cycle statistics of criterion 1, without root, VMs or a capture."""
import argparse
import json
import sys
from pathlib import Path

import pytest

from scripts import collection, sum_v6
from skuska import dummy_v6

ROOT = Path(__file__).resolve().parents[2]


def make_test(name="D1", **changes):
    a = argparse.Namespace(protocol=(ROOT / "config/dummy-v6.json").resolve(), test=name, runs=3, cycles=720,
                           vms="v6a,v6b", scenarios="v6a=eshop_low:corp_high:eshop_high,v6b=corp_low", scale="",
                           no_events=False, controls_run=0, raw="move")
    for key, value in changes.items():
        setattr(a, key, value)
    return dummy_v6.Test(a, collection.protocol(a.protocol))


def test_the_runs_of_a_test_alternate_the_scenarios_and_carry_valid_events():
    t = make_test()
    sessions = t.sessions()
    assert [(s["run"], s["vm"], s["scenario"]) for s in sessions] == [
        (1, "v6a", "eshop_low"), (1, "v6b", "corp_low"), (2, "v6a", "corp_high"), (2, "v6b", "corp_low"),
        (3, "v6a", "eshop_high"), (3, "v6b", "corp_low")]
    for s in sessions:
        assert len(s["events"]) == 3
        collection.diagnostic_events(t.p, json.dumps(s["events"]), 720)  # The rule of every --events.
    plan = sum_v6.plan_test(t.p, sessions)
    assert {s["session"] for s in plan["steps"]} <= {s["id"] for s in sessions}


def test_the_controls_run_holds_three_controls_of_classes_a_and_b_and_no_events():
    """CONTROLS_RUN_RULE: every VM's session of the run named holds slots_per_session controls of distinct kinds, at
    least one of class A and one of class B (a dose of its doses), polarity control, and no events; the other runs
    keep their events and no controls."""
    t = make_test("D1R", controls_run=2)
    sessions = t.sessions()
    kinds = t.p["controls"]["kinds"]
    for s in sessions:
        if s["run"] != 2:
            assert len(s["events"]) == 3 and s["controls"] == []
            continue
        assert s["events"] == [] and len(s["controls"]) == t.p["controls"]["slots_per_session"] == 3
        assert {c["class"] for c in s["controls"]} == {"A", "B"}
        assert len({c["kind"] for c in s["controls"]}) == 3 and {c["polarity"] for c in s["controls"]} == {"control"}
        for c in s["controls"]:
            assert c["class"] == kinds[c["kind"]]["class"]
            assert c["dose"] is None if c["class"] == "A" else c["dose"] in kinds[c["kind"]]["doses"]
        # The rule of every --controls, on what the driver passes to the collector.
        given = [{k: c[k] for k in collection.DIAGNOSTIC_CONTROL_KEYS} for c in s["controls"]]
        assert collection.diagnostic_controls(t.p, json.dumps(given), 720) == s["controls"]
    assert sum(s["run"] == 2 for s in sessions) == 2  # Both VMs.


def test_the_controls_run_also_holds_its_controls_with_no_events():
    t = make_test("D1R", controls_run=1, no_events=True)
    sessions = t.sessions()
    assert all(s["events"] == [] for s in sessions)
    assert [len(s["controls"]) for s in sessions] == [3, 3, 0, 0, 0, 0]


def test_the_controls_of_a_seed_are_drawn_again_the_same():
    first, second = make_test("D1R", controls_run=3), make_test("D1R", controls_run=3)
    second.id = first.id  # The stream of a session is seeded by the test's id, VM and run.
    assert first.sessions() == second.sessions()
    third = make_test("D1R", controls_run=3)
    third.id = first.id + "-other"
    assert [s["controls"] for s in third.sessions()] != [s["controls"] for s in first.sessions()]


def test_the_class_mix_holds_over_many_seeds():
    t = make_test("D1R", controls_run=1, runs=1)
    for n in range(40):
        t.id = f"dummy-v6-d1r-seed{n}"
        for s in t.sessions():
            assert {c["class"] for c in s["controls"]} == {"A", "B"} and len(s["controls"]) == 3


@pytest.mark.parametrize("changes, reason", [
    ({"controls_run": 4}, "invalid --controls-run 4: a run of the test (1 to 3) or 0"),
    ({"controls_run": -1}, "invalid --controls-run -1: a run of the test (1 to 3) or 0"),
    ({"name": "D0", "runs": 1, "no_events": True, "controls_run": 1},
     "D0 has no run of controls: its run holds the D0 sequence"),
], ids=["after_the_last_run", "negative", "d0"])
def test_a_controls_run_outside_the_test_is_refused(changes, reason):
    t = make_test(**changes)
    with pytest.raises(ValueError) as refused:
        t.sessions()
    assert str(refused.value) == reason


def test_the_collector_gets_controls_or_events_never_both():
    t = make_test("D1R", controls_run=2)
    for s in t.sessions():
        argv = [str(x) for x in t.collect_command(s, Path("/nonexistent") / s["vm"])]
        assert argv[argv.index("--session-id") + 1] == s["id"] and argv[argv.index("--vm") + 1] == s["vm"]
        if s["run"] == 2:
            assert "--events" not in argv
            assert json.loads(argv[argv.index("--controls") + 1]) == [
                {k: c[k] for k in ("kind", "polarity", "dose", "start_s", "duration_s")} for c in s["controls"]]
        else:
            assert "--controls" not in argv and json.loads(argv[argv.index("--events") + 1]) == s["events"]


def test_the_noise_plan_keeps_v2_and_v3_steps_out_of_the_control_windows():
    """sum_v6.plan_test reads session["controls"] (start_s, duration_s): no V2 or V3 step of a controls session
    overlaps [start - exclusion_s[0], end + exclusion_s[1]] of a control, and candidates there are dropped."""
    t = make_test("D1R", controls_run=2)
    sessions = t.sessions()
    plan = sum_v6.plan_test(t.p, sessions, {"V2": 30.0, "V3": 30.0})
    before, after = t.p["v6"]["exclusion_s"]
    dropped = 0
    for s in sessions:
        if s["run"] != 2:
            continue
        windows = [(c["start_s"] - before, c["start_s"] + c["duration_s"] + after) for c in s["controls"]]
        steps = [x for x in plan["steps"] if x["session"] == s["id"] and x["layer"] in sum_v6.WINDOWED]
        assert steps  # The scale leaves steps outside the windows.
        for x in steps:
            assert not any(x["t_s"] < b and x["t_s"] + x["duration_s"] > a for a, b in windows), x
        dropped += sum(x["session"] == s["id"] and "protected window" in x["reason"] for x in plan["dropped"])
    assert dropped > 0


def test_d0_has_no_events_and_every_type_once():
    t = make_test("D0", runs=1, no_events=True)
    sessions = t.sessions()
    assert all(s["events"] == [] for s in sessions)
    plan = sum_v6.plan_d0(t.p, sessions[0], "v6a")
    kinds = [s["type"] for s in plan["steps"]]
    assert set(kinds) == {"v1_timer", *(k for layer in sum_v6.LAYERS for k in sum_v6.TYPES[layer])}


def test_cycle_stats_count_missed_deadlines_and_read_errors(tmp_path):
    for seq, (total, full, skipped, errors) in enumerate([(800, True, 0, 0), (300, False, 0, 0), (5200, False, 0, 0),
                                                          (400, False, 1, 0), (350, False, 0, 2)]):
        (tmp_path / f"frame{seq}.json").write_text(json.dumps({
            "schema": "vmicollect/1", "capture": {"total_ms": total}, "output": {"full": full},
            "sched": {"lateness_s": 0.001 * seq, "skipped_before": skipped},
            "stats": {"read_errors": errors, "filled_zero": 0}}))
    stats = dummy_v6.cycle_stats(tmp_path, 5)
    assert stats["frames"] == 5 and stats["cycles_over_interval"] == 1 and stats["skipped_slots"] == 1
    assert stats["missed_deadlines"] == 2 and stats["read_errors"] == 2
    assert stats["delta_ms"]["max"] == 5200 and stats["full_ms"]["p50"] == 800
    assert dummy_v6.nearest_rank([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], .95) == 10


class Archiver:
    def __init__(self, alive):
        self.alive = alive

    def is_alive(self):
        return self.alive


def batch(t, run=1):
    return [s for s in t.sessions() if s["run"] == run]


def test_a_run_waits_for_the_archiver_to_free_the_space_of_its_scenarios(tmp_path, monkeypatch):
    t = make_test()
    t.dir = tmp_path
    need = (t.p["min_free_gib"] + dummy_v6.RUN_RAW_GIB["eshop_low"] + dummy_v6.RUN_RAW_GIB["corp_low"]) * 2**30
    assert t.space_gate([], batch(t), free=lambda path: need) == 0
    levels = iter([need - 1, need - 1, need - 1, need, need])
    monkeypatch.setattr(dummy_v6.time, "sleep", lambda s: None)
    assert t.space_gate([Archiver(True)], batch(t), free=lambda path: next(levels)) >= 0
    events = [json.loads(line)["event"] for line in (tmp_path / "dummy_v6.jsonl").read_text().splitlines()]
    assert events == ["space-wait", "space-ok"]


def test_a_run_of_a_high_scenario_needs_its_larger_raw(tmp_path):
    t = make_test()
    t.dir = tmp_path
    low = (t.p["min_free_gib"] + dummy_v6.RUN_RAW_GIB["eshop_low"] + dummy_v6.RUN_RAW_GIB["corp_low"]) * 2**30
    with pytest.raises(ValueError, match="no archiver left"):
        t.space_gate([], batch(t, run=2), free=lambda path: low)


def test_a_vm_on_the_hdd_needs_its_raw_on_the_hdd_only(tmp_path, monkeypatch):
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    ssd.mkdir(), hdd.mkdir()
    monkeypatch.setattr(dummy_v6, "RAW_HOME", hdd / "raw")
    monkeypatch.setattr(dummy_v6, "device", {ssd: 1, hdd: 2}.get)
    t = make_test(hdd_output="v6b")
    t.dir = ssd
    gib, reserve = 2**30, t.p["min_free_gib"]
    sizes = {ssd: (reserve + dummy_v6.RUN_RAW_GIB["eshop_low"]) * gib,
             hdd: (reserve + dummy_v6.RUN_RAW_GIB["corp_low"]) * gib}
    assert t.space_gate([], batch(t), free=lambda path: sizes[path]) == 0
    sizes[hdd] -= 1
    with pytest.raises(ValueError, match=str(hdd)):
        t.space_gate([], batch(t), free=lambda path: sizes[path])


def test_a_scenario_without_a_raw_size_is_refused():
    with pytest.raises(ValueError, match="no raw size of scenario 'nove'"):
        dummy_v6.run_raw_gib("nove")


def test_a_run_without_space_and_without_an_archiver_is_refused(tmp_path):
    t = make_test()
    t.dir = tmp_path
    with pytest.raises(ValueError, match="no archiver left"):
        t.space_gate([Archiver(False)], batch(t), free=lambda path: 0)


class Limits:
    def __init__(self, soft, hard):
        self.soft, self.hard, self.RLIMIT_NOFILE, self.RLIM_INFINITY = soft, hard, 7, -1

    def getrlimit(self, which):
        return self.soft, self.hard

    def setrlimit(self, which, limits):
        self.soft, self.hard = limits


def test_the_driver_raises_its_open_files_to_the_generators_cap(monkeypatch):
    t = make_test()
    need = max(prof["max_concurrent"] for prof in t.p["profiles"].values()) + dummy_v6.NOFILE_MARGIN
    limits = Limits(1024, 524288)
    monkeypatch.setattr(dummy_v6, "resource", limits)
    monkeypatch.setattr(t, "limit_probe", lambda: ["echo", str(limits.soft)])
    assert t.nofile() == {"need": need, "soft_before": 1024, "hard": 524288, "child_soft": need}
    assert limits.soft == need > 12000


def test_a_hard_limit_below_the_cap_is_refused(monkeypatch):
    t = make_test()
    monkeypatch.setattr(dummy_v6, "resource", Limits(1024, 4096))
    with pytest.raises(ValueError, match="hard limit of open files 4096"):
        t.nofile()


def test_a_limit_a_child_does_not_get_is_refused(monkeypatch):
    t = make_test()
    monkeypatch.setattr(dummy_v6, "resource", Limits(1024, 524288))
    monkeypatch.setattr(t, "limit_probe", lambda: ["echo", "1024"])
    with pytest.raises(ValueError, match="a child of the driver gets 1024 open files"):
        t.nofile()


def test_the_stagger_and_the_hdd_list_name_vms_of_the_test_only():
    assert dummy_v6.parse_stagger("v6b=900", ["v6a", "v6b"]) == {"v6b": 900}
    assert dummy_v6.parse_stagger("", ["v6a", "v6b"]) == {}
    for bad in ("v6a=900", "v6c=900", "v6b=0", "v6b=x", "v6b=900,v6b=60"):
        with pytest.raises(ValueError, match="invalid stagger"):
            dummy_v6.parse_stagger(bad, ["v6a", "v6b"])
    assert dummy_v6.parse_vms("v6b", ["v6a", "v6b"]) == ["v6b"]
    with pytest.raises(ValueError, match="invalid VM list"):
        dummy_v6.parse_vms("v6b,v6b", ["v6a", "v6b"])


def test_a_vm_on_the_hdd_writes_through_a_link_and_its_raw_may_be_deleted_there_only(tmp_path, monkeypatch):
    base, home = tmp_path / "collections" / "dummy-v6", tmp_path / "hdd"
    monkeypatch.setattr(dummy_v6, "BASE", base)
    monkeypatch.setattr(dummy_v6, "RAW_HOME", home)
    t = make_test(hdd_output="v6b", raw="delete")
    t.dir = base / t.id
    link = t.vm_base("v6b")
    assert link == t.dir / "v6b" and link.is_symlink() and link.resolve() == home / t.id / "v6b"
    assert not t.vm_base("v6a").is_symlink()
    for vm in ("v6a", "v6b"):
        (t.vm_base(vm) / f"s_{vm}" / "raw").mkdir(parents=True)
        (t.vm_base(vm) / f"s_{vm}" / "session.json").write_text("{}")
    assert t.peers(t.vm_base("v6a") / "s_v6a") == [link / "s_v6b"]
    assert t.place_raw(link / "s_v6b").startswith("deleted") and not (home / t.id / "v6b" / "s_v6b" / "raw").exists()
    stray = tmp_path / "elsewhere" / "s"
    (stray / "raw").mkdir(parents=True)
    with pytest.raises(ValueError, match="refusing to delete"):
        t.place_raw(stray)


def test_the_compressed_size_is_counted_as_it_streams(tmp_path):
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw" / "a.vmicd").write_bytes(b"\0" * 2**20)
    size = dummy_v6.compressed_size(tmp_path)
    assert size and size < 2**16
    assert dummy_v6.compressed_size(tmp_path / "missing") is None


def test_a_failed_owner_probe_names_its_exit_code_and_error(monkeypatch):
    t = make_test()
    monkeypatch.setattr(dummy_v6, "resource", Limits(1024, 524288))
    monkeypatch.setattr(t, "limit_probe", lambda: ["sh", "-c", "echo runuser: nope >&2; exit 1"])
    with pytest.raises(ValueError, match="rc 1, stdout '', stderr 'runuser: nope"):
        t.nofile()


def test_an_error_that_ends_the_driver_is_in_its_records(tmp_path, monkeypatch):
    """ERROR_RULE: the cause stays readable to the operator, not only in the journal of the root unit."""
    monkeypatch.setattr(dummy_v6, "BASE", tmp_path)
    monkeypatch.setattr(dummy_v6.signal, "signal", lambda *args: None)  # main's handlers stay out of pytest.

    def fail(self):
        raise RuntimeError("probe broke")
    monkeypatch.setattr(dummy_v6.Test, "run", fail)
    with pytest.raises(RuntimeError, match="probe broke"):
        dummy_v6.main(["run", "--protocol", str(ROOT / "config/dummy-v6.json"), "--test", "D2", "--runs", "1"])
    [log] = tmp_path.glob("dummy-v6-d2-*/dummy_v6.jsonl")
    record = json.loads(log.read_text().splitlines()[-1])
    assert record["event"] == "test-error" and record["error"] == "RuntimeError: probe broke"
    assert "Traceback" in record["traceback"]


def test_the_limit_probe_is_a_plain_child_never_runuser(monkeypatch):
    """runuser resets RLIMIT_NOFILE (util-linux 2.38+): the probe of D2 through it stopped the driver at its start."""
    t = make_test()
    monkeypatch.setenv("SUDO_USER", "eh")
    monkeypatch.setattr(dummy_v6.os, "geteuid", lambda: 0)
    assert t.as_owner(["x"])[0] == "runuser"  # The owner's commands do go through runuser as root ...
    assert "runuser" not in t.limit_probe() and t.limit_probe()[0] == dummy_v6.PYTHON  # ... the probe does not.


def test_the_raised_limit_reaches_a_plain_child(monkeypatch):
    t = make_test()
    monkeypatch.setattr(dummy_v6, "PYTHON", sys.executable)  # A worktree has no .venv of its own.
    soft, hard = dummy_v6.resource.getrlimit(dummy_v6.resource.RLIMIT_NOFILE)
    try:
        dummy_v6.resource.setrlimit(dummy_v6.resource.RLIMIT_NOFILE, (1024, hard))
        assert t.nofile()["child_soft"] >= 13850
    finally:
        dummy_v6.resource.setrlimit(dummy_v6.resource.RLIMIT_NOFILE, (soft, hard))


class Proc:
    pid, returncode = 4242, 0

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0


def test_the_host_steps_run_in_an_executor_of_their_own_until_the_run_ends(tmp_path, monkeypatch):
    """HOST_RULE: the H steps of a run do not end with the first VM's session (D1 run 3)."""
    t = make_test()
    t.dir = tmp_path
    started = []
    monkeypatch.setattr(dummy_v6.subprocess, "Popen", lambda command, **kw: started.append(command) or Proc())
    sid, proc = t.host_executor(batch(t))
    [command] = started
    assert sid.endswith("_1_v6a_eshop_low") and "--only-host" in command and "--host-steps" not in command
    assert str(tmp_path / "sum_vykonany_h.jsonl") in map(str, command)
    assert dummy_v6.end_executor(proc) == 0


def test_d0_keeps_its_host_steps_in_the_first_vms_executor(tmp_path):
    t = make_test("D0", runs=1, no_events=True)
    t.dir = tmp_path
    assert t.host_executor(batch(t)) is None
