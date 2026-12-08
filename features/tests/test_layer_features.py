"""The layer of the process list in the row's features (package F, features/snapshot.py objekty_z_pohladu): the
count comes from the layer, sockets and memory patterns read only the processes whose task_struct page agrees with
the layer, the integrity checks compare the snapshot with itself, and quality records the layer. The view is a stub."""
from features import snapshot


class View:
    ktext_shift = 0

    def __init__(self, procs):
        self.procs, self.asked = procs, {}

    def profile_boot_mismatch(self):
        return None

    def processes(self, layer=None):
        self.asked["layer"] = layer
        return self.procs

    def modules(self):
        return {"modules": [], "count": 7, "truncated": False, "stop_reason": None}

    def sockets(self, procs=None):
        self.asked["sockets"] = [p["pid"] for p in procs]
        return {"sockets": [], "count": 0, "truncated": False, "stop_reason": None}

    def memory_patterns(self, procs=None):
        self.asked["patterns"] = [p["pid"] for p in procs]
        return {"patterns": [], "wx_processes": 0, "memfd_processes": 0, "count": 0, "truncated": False,
                "stop_reason": None}


def proc(pid, in_snapshot=True):
    return {"pid": pid, "tgid": pid, "comm": "p%d" % pid, "kernel_thread": False, "task_va": 0x1000 * pid,
            "in_snapshot": in_snapshot}


def run(monkeypatch, procs):
    seen = {}

    def check_all(view, procs=None, mods=None):
        seen["procs"] = procs
        return {"findings": [], "summary": {"inconclusive": [], "syscall_hooks": 0}}

    monkeypatch.setattr(snapshot.checks, "check_all", check_all)
    view = View(procs)
    values, state, notes = snapshot.objekty_z_pohladu(view, layer={"schema": "vmicollect/tasks-walk/1"})
    return view, values, state, notes, seen


def test_layer_counts_and_snapshot_reads(monkeypatch):
    snapshot_result = {"processes": [proc(1), proc(3)], "count": 2, "truncated": True, "stop_reason": "cyklus v zozname",
                       "walk": None}
    layer = {"used": True, "attempts": 2, "mismatch": 1, "mismatched": [{"pid": 2}], "snapshot_walk": None,
             "snapshot_truncated": True, "snapshot_count": 2}
    procs = {"processes": [proc(1), proc(2, in_snapshot=False), proc(3)], "count": 3, "truncated": False,
             "stop_reason": None, "walk": "layer", "backward": {"closed": False, "agrees": False},
             "layer": layer, "snapshot": snapshot_result}
    view, values, state, notes, seen = run(monkeypatch, procs)
    assert view.asked["layer"] == {"schema": "vmicollect/tasks-walk/1"}
    assert values["proc_total"] == 3 and view.asked["sockets"] == [1, 3] and view.asked["patterns"] == [1, 3]
    assert seen["procs"] is snapshot_result
    q = state["quality"]
    assert q["process_walk"] == "layer" and q["process_layer"] == layer
    assert q["behavior_valid"] is True and q["truncated_traversals"] == []
    assert any("nesedia so strankou task_struct" in n for n in notes)


def test_unused_layer_is_noted_and_the_snapshot_rules_stand(monkeypatch):
    procs = {"processes": [proc(1)], "count": 1, "truncated": True, "stop_reason": "cyklus v zozname", "walk": None,
             "backward": {"closed": False, "agrees": False},
             "layer": {"used": False, "reason": "dociatanie sa neuzavrelo (cyklus v zozname)"}}
    view, values, state, notes, seen = run(monkeypatch, procs)
    assert seen["procs"] is procs
    q = state["quality"]
    assert q["truncated_traversals"] == ["processes"] and q["behavior_valid"] is False
    assert q["process_layer"] == {"used": False, "reason": "dociatanie sa neuzavrelo (cyklus v zozname)"}
    assert any("vrstva dociatania sa nepouzila" in n for n in notes)


def test_no_layer_keeps_the_row_as_before(monkeypatch):
    procs = {"processes": [proc(1)], "count": 1, "truncated": False, "stop_reason": None, "walk": "next",
             "backward": {"closed": True, "agrees": True}}
    view, values, state, notes, seen = run(monkeypatch, procs)
    assert state["quality"]["process_layer"] is None and seen["procs"] is procs
