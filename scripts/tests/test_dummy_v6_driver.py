"""The dummy driver of protocol v6 (skuska/dummy_v6.py): the sessions of a test, their events, the plan and the
cycle statistics of criterion 1, without root, VMs or a capture."""
import argparse
import json
from pathlib import Path

import pytest

from scripts import collection, sum_v6
from skuska import dummy_v6

ROOT = Path(__file__).resolve().parents[2]


def make_test(name="D1", **changes):
    a = argparse.Namespace(protocol=(ROOT / "config/dummy-v6.json").resolve(), test=name, runs=3, cycles=720,
                           vms="v6a,v6b", scenarios="v6a=eshop_low:corp_high:eshop_high,v6b=corp_low", scale="",
                           no_events=False, raw="move")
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


def test_a_run_waits_for_the_archiver_to_free_the_space_of_one_run_per_vm(tmp_path, monkeypatch):
    t = make_test()
    t.dir = tmp_path
    need = (t.p["min_free_gib"] + 2 * dummy_v6.RUN_RAW_GIB) * 2**30
    assert t.space_gate([], free=lambda: need) == 0
    levels = iter([need - 1, need - 1, need - 1, need, need])
    monkeypatch.setattr(dummy_v6.time, "sleep", lambda s: None)
    assert t.space_gate([Archiver(True)], free=lambda: next(levels)) >= 0
    events = [json.loads(line)["event"] for line in (tmp_path / "dummy_v6.jsonl").read_text().splitlines()]
    assert events == ["space-wait", "space-ok"]


def test_a_run_without_space_and_without_an_archiver_is_refused(tmp_path):
    t = make_test()
    t.dir = tmp_path
    with pytest.raises(ValueError, match="no archiver left"):
        t.space_gate([Archiver(False)], free=lambda: 0)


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
