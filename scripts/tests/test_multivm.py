"""Several lab VMs on one host: naming, group plan, exclusivity, audit lock. No root, no libvirt."""
import fcntl
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest

from scripts import campaign as c
from scripts import collection
from scripts import labctl
from scripts.collection_archive import digest, read_json, write_new

VMS = [{"name": "a", "domain": "hyptcn-lab", "port": 18080}, {"name": "b", "domain": "hyptcn-lab-b", "port": 18081}]


ROLES = {"train": 6, "dev": 2, "calibration": 4, "test_benign": 4}  # Groups over all VMs.
REPLACEMENT = {"max_per_campaign": 2, "same": ["vm", "role", "scenario"],
               "covers": ["audit_rejected", "capture_incomplete"]}


def multi_protocol(tmp_path, vms=VMS, **changes):
    doc = json.loads(collection.DEFAULT.read_text())
    doc["roles"] = ROLES
    if vms is not None:
        del doc["domain"], doc["target"]
        doc["vms"] = vms
    doc.update(changes)
    path = tmp_path / f"protocol-{'multi' if vms else 'single'}.json"
    path.write_text(json.dumps(doc))
    return path


@pytest.fixture(autouse=True)
def no_inherited_lock(monkeypatch):
    monkeypatch.delenv("HYPTCN_COLLECTION_LOCK_FD", raising=False)


# --- labctl: per-VM names ---------------------------------------------------------------------

def test_single_vm_keeps_original_names():
    lab = labctl.Lab()
    assert lab.state_file == labctl.REPO / "vms/lab-state.json"
    assert lab.unit == "hyptcn-lab-traffic"
    assert lab.target() == "http://127.0.0.1:18080"
    assert lab.traffic_status == labctl.REPO / "data/lab/traffic.json"


def test_named_vm_has_its_own_state_unit_port_and_status():
    lab = labctl.Lab(domain="hyptcn-lab-b", vm="b", port=18081)
    assert lab.state_file == labctl.REPO / "vms/lab-state-b.json"
    assert lab.unit == "hyptcn-lab-traffic-b"
    assert lab.target() == "http://127.0.0.1:18081"
    assert lab.traffic_status == labctl.REPO / "data/lab/traffic-b.json"
    for bad in ({"vm": "../x"}, {"vm": "B"}, {"port": 80}, {"port": "18081"}):
        with pytest.raises(ValueError):
            labctl.Lab(**{"domain": "hyptcn-lab-b", "vm": "b", "port": 18081, **bad})


@pytest.mark.parametrize("argv", [["status", "--vm", "b"], ["status", "--port", "18081"], ["clone"]])
def test_labctl_refuses_half_named_vm_before_touching_anything(argv, monkeypatch):
    monkeypatch.setattr(labctl, "run", lambda *a, **k: pytest.fail("no command may run"))
    monkeypatch.setattr(labctl.subprocess, "run", lambda *a, **k: pytest.fail("no command may run"))
    with pytest.raises(SystemExit):
        labctl.main(argv)


def fake_clone(tmp_path, monkeypatch, lab, source_size=3 << 30):
    calls = []
    monkeypatch.setattr(labctl, "REPO", tmp_path)
    monkeypatch.setattr(labctl.shutil, "which", lambda name: "/usr/bin/" + name)

    def run(args, **kw):
        args = list(map(str, args))
        calls.append(args)
        if args[:2] == ["qemu-img", "convert"]:
            Path(args[-1]).write_bytes(b"disk")
        if args[0] == "guestfish":
            assert Path(args[args.index("-a") + 1]).name.endswith(".partial.qcow2")  # Not yet the VM's disk.

    def virsh(*args):
        calls.append(list(args))
        return {"list": "hyptcn-guest", "domstate": "shut off", "define": "",
                "dumpxml": "<domain><devices><disk device='disk'><source file='/x/guest.qcow2'/></disk>"
                           "</devices></domain>"}[args[0]]
    monkeypatch.setattr(labctl, "run", run)
    monkeypatch.setattr(lab, "virsh", virsh)
    # Package B11: clone makes sure of the session daemon before its first virsh call; one runs in its unit here.
    monkeypatch.setattr(labctl, "session_daemon", lambda: (5151, "/user.slice/user@1000.service/hyptcn-libvirtd.service",
                                                           "0"))
    monkeypatch.setattr(labctl.subprocess, "check_output",
                        lambda args, **kw: json.dumps({"virtual-size": source_size}))
    lab.clone("hyptcn-guest")
    definition = ET.parse(tmp_path / "vms" / f"{lab.domain}.xml")
    return calls, definition


def test_clone_of_named_vm_gets_identity_before_first_boot(tmp_path, monkeypatch):
    lab = labctl.Lab(domain="hyptcn-lab-b", vm="b", port=18081)
    calls, definition = fake_clone(tmp_path, monkeypatch, lab)
    order = [call[0] for call in calls]
    assert order.index("qemu-img") < order.index("guestfish") < order.index("define")
    assert ["qemu-img", "resize", str(tmp_path / "vms/hyptcn-lab-b.partial.qcow2"), "20G"] in calls
    assert [c[:2] for c in calls if c[0] == "qemu-img"] == [["qemu-img", "convert"], ["qemu-img", "resize"]]
    assert "start" not in order
    guestfish = next(call for call in calls if call[0] == "guestfish")
    machine_id = guestfish[guestfish.index("/etc/machine-id") + 1]
    assert re.fullmatch(r"[0-9a-f]{32}\n", machine_id)
    assert guestfish[guestfish.index("/etc/hostname") + 1] == "hyptcn-lab-b\n"
    assert definition.find("./devices/interface/portForward/range").get("start") == "18081"
    assert (tmp_path / "vms/hyptcn-lab-b.qcow2").exists()
    assert not (tmp_path / "vms/hyptcn-lab-b.partial.qcow2").exists()


def test_clone_of_single_vm_is_unchanged(tmp_path, monkeypatch):
    calls, definition = fake_clone(tmp_path, monkeypatch, labctl.Lab())
    assert "guestfish" not in [call[0] for call in calls]
    assert not any(call[:2] == ["qemu-img", "resize"] for call in calls)
    assert definition.find("./devices/interface/portForward/range").get("start") == "18080"


def test_wrong_port_cannot_reach_another_vm(monkeypatch):
    lab = labctl.Lab(domain="hyptcn-lab-b", vm="b", port=18081)
    xml = ("<domain><description>hyptcn3 benign persistent lab</description><devices><interface>"
           "<portForward><range start='18080' to='8080'/></portForward></interface></devices></domain>")
    monkeypatch.setattr(lab, "virsh", lambda *args: xml)
    with pytest.raises(RuntimeError, match="does not forward host port 18081"):
        lab.owned()
    lab.port = 18080
    lab.owned()


# --- protocol and plan ------------------------------------------------------------------------

def test_single_vm_protocol_is_one_unnamed_vm():
    p = collection.protocol(collection.DEFAULT)
    assert collection.vms(p) == [{"name": None, "domain": p["domain"], "target": p["target"]}]
    assert collection.for_vm(p, None) is p
    assert collection.labctl_args(p) == ["--domain", p["domain"]]
    assert all("vm" not in s for s in collection.plan(p)["sessions"])
    with pytest.raises(ValueError, match="no VM a"):
        collection.for_vm(p, "a")


def test_vm_view_of_a_multi_vm_protocol(tmp_path):
    p = collection.protocol(multi_protocol(tmp_path))
    b = collection.for_vm(p, "b")
    assert (b["vm"], b["domain"], b["target"]) == ("b", "hyptcn-lab-b", "http://127.0.0.1:18081")
    assert collection.labctl_args(b) == ["--domain", "hyptcn-lab-b", "--vm", "b", "--port", "18081"]
    with pytest.raises(ValueError, match="choose one of: a, b"):
        collection.for_vm(p, None)
    with pytest.raises(ValueError, match="no VM c"):
        collection.for_vm(p, "c")


@pytest.mark.parametrize("vms, changes, message", [
    (VMS, {"domain": "hyptcn-lab"}, "either vms or one domain"),
    ([], {}, "either vms or one domain"),
    ([VMS[0], {**VMS[1], "port": 18080}], {}, "unique"),
    ([VMS[0], {**VMS[1], "domain": "hyptcn-lab"}], {}, "unique"),
    ([VMS[0], {**VMS[1], "name": "B/../x"}], {}, "invalid VM"),
    ([VMS[0], {**VMS[1], "port": 80}], {}, "invalid VM"),
    (VMS, {"roles": {"train": 2, "dev": 1, "calibration": 2, "test_benign": 2}}, "every role"),
])
def test_protocol_rejects_ambiguous_vm_lists(tmp_path, vms, changes, message):
    with pytest.raises(ValueError, match=message):
        collection.protocol(multi_protocol(tmp_path, vms, **changes))


def test_multi_vm_plan_is_the_single_vm_plan_with_a_vm_per_group(tmp_path):
    p = collection.protocol(multi_protocol(tmp_path))
    result = collection.plan(p)
    assert collection.plan(collection.protocol(multi_protocol(tmp_path))) == result  # Fixed before collection.
    single = collection.plan(collection.protocol(multi_protocol(tmp_path, None)))["sessions"]
    assert len(single) == 16 * 6
    assert [{k: v for k, v in s.items() if k != "vm"} for s in result["sessions"]] == single
    owner = {}
    for s in result["sessions"]:
        assert owner.setdefault(s["group"], s["vm"]) == s["vm"]  # A group is one boot of one VM.
    assert result["sessions_per_vm"] == {"a": len(single) // 2, "b": len(single) // 2}


@pytest.mark.parametrize("vms", [VMS, [*VMS, {"name": "c", "domain": "hyptcn-lab-c", "port": 18082}]])
def test_every_role_has_groups_on_every_vm_in_role_order(tmp_path, vms):
    roles = {"train": 6, "dev": 3, "calibration": 4, "test_benign": 4, "test_events": 8}
    p = collection.protocol(multi_protocol(tmp_path, vms, roles=roles))
    sessions = collection.plan(p)["sessions"]
    names = {v["name"] for v in vms}
    for role in roles:
        assert {s["vm"] for s in sessions if s["role"] == role} == names
    order = list(roles)
    for name in names:  # Train before test within each VM.
        mine = [order.index(s["role"]) for s in sessions if s["vm"] == name]
        assert mine == sorted(mine)


def test_odd_and_even_groups_are_not_split_by_vm(tmp_path):
    """The classifier trains on odd and tests on even test_events groups; VM must not be that split."""
    p = collection.protocol(multi_protocol(tmp_path, roles={"test_events": 8, "test_events_e2": 2}))
    groups = {s["group"]: s["vm"] for s in collection.plan(p)["sessions"]}
    for parity in (0, 1):
        on = {vm for group, vm in groups.items()
              if group.startswith("test_events-") and int(group.rsplit("-", 1)[1]) % 2 == parity}
        assert on == {"a", "b"}
    assert sorted(vm for group, vm in groups.items() if group.startswith("test_events-")) == ["a"] * 4 + ["b"] * 4
    assert {vm for group, vm in groups.items() if group.startswith("test_events_e2-")} == {"a", "b"}


# --- per-domain exclusivity -------------------------------------------------------------------

def blocked(base, domain=None):
    with pytest.raises(BlockingIOError):
        with collection.collection_lock(base, domain):
            pass


def test_collection_lock_refuses_only_the_same_domain(tmp_path):
    with collection.collection_lock(tmp_path, "hyptcn-lab"):
        with collection.collection_lock(tmp_path, "hyptcn-lab-b"):
            blocked(tmp_path, "hyptcn-lab-b")
        blocked(tmp_path, "hyptcn-lab")
        blocked(tmp_path)  # A single-VM run or the detector (exclusive .lock) is refused meanwhile.
    with collection.collection_lock(tmp_path):
        blocked(tmp_path, "hyptcn-lab-b")
    with collection.collection_lock(tmp_path, "hyptcn-lab"):
        pass


def test_domain_lock_is_inherited_by_the_capture_child(tmp_path, monkeypatch):
    with collection.collection_lock(tmp_path, "hyptcn-lab") as fd:
        monkeypatch.setenv("HYPTCN_COLLECTION_LOCK_FD", str(fd))
        with collection.collection_lock(tmp_path, "hyptcn-lab"):
            pass
        with pytest.raises(ValueError, match="another file"):
            with collection.collection_lock(tmp_path, "hyptcn-lab-b"):
                pass


PROCESSES = [
    (10, [b"/usr/bin/python3", b"/repo/scripts/host_traffic.py", b"--profile", b"lab",
          b"--target", b"http://127.0.0.1:18080", b"--dur", b"0"]),
    (11, [b"python3", b"scripts/host_traffic.py", b"--target=http://127.0.0.1:18081"]),
    (20, [b"vmicollect/build/vmicollect", b"run", b"-o", b"vm.domain=hyptcn-lab", b"-o", b"vm.backend=ebpf"]),
    (21, [b"/repo/vmicollect/build/vmicollect", b"run", b"-o", b"vm.domain=hyptcn-lab-b"]),
    (30, [b"vim", b"notes about host_traffic.py --target http://127.0.0.1:18080 vm.domain=hyptcn-lab"]),
]


def test_foreign_traffic_and_collectors_are_judged_per_vm(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "processes", lambda: iter(PROCESSES))
    monkeypatch.setattr(collection, "qemu_process", lambda domain: {"pid": len(domain)})
    p = collection.protocol(multi_protocol(tmp_path))
    a, b = collection.for_vm(p, "a"), collection.for_vm(p, "b")
    assert collection.foreign_traffic(a) == [10] and collection.foreign_traffic(b) == [11]
    assert collection.foreign_traffic(a, {10}) == []  # The session's own generator.
    assert collection.collectors("hyptcn-lab") == [20] and collection.collectors("hyptcn-lab-b") == [21]
    assert collection.collectors("hyptcn-lab-c") == []
    # Single-VM protocol: any generator on the host is foreign, as before.
    assert collection.foreign_traffic(collection.protocol(collection.DEFAULT)) == [10, 11]
    assert collection.other_vms(a) == [{"vm": "b", "domain": "hyptcn-lab-b", "qemu": {"pid": 12},
                                        "collectors": [21], "generators": [11]}]


def test_monitor_labels_processes_per_vm(tmp_path):
    single = collection.protocol(collection.DEFAULT)
    assert collection.monitor_matches(single) == [
        "qemu=guest=hyptcn-lab,", "vmicollect=vmicollect/build/vmicollect", "traffic=host_traffic.py",
        "passt=^passt ", "monitor=host_monitor.py"]
    p = collection.protocol(multi_protocol(tmp_path))
    matches = dict((label, re.compile(rx)) for label, _, rx in
                   (m.partition("=") for m in collection.monitor_matches(collection.for_vm(p, "a"))))
    lines = {  # Assumed command lines; the passt one is libvirt's usual form.
        "qemu": "/usr/bin/qemu-system-x86_64 -name guest={domain},debug-threads=on -S",
        "vmicollect": "vmicollect/build/vmicollect run -o vm.domain={domain} -o vm.backend=ebpf",
        "traffic": "/usr/bin/python3 /repo/scripts/host_traffic.py --profile lab --target http://127.0.0.1:{port} --dur 0",
        "passt": "passt --one-off --socket /run/user/1000/libvirt/qemu/run/passt/3-{domain}-net0.socket "
                 "--tcp-ports 127.0.0.1/{port}:8080"}
    for kind, line in lines.items():
        own, other = line.format(**VMS[0]), line.format(**VMS[1])
        assert matches[kind].search(own) and not matches[kind].search(other)
        assert matches[kind + "@b"].search(other) and not matches[kind + "@b"].search(own)


def test_session_records_cover_both_layouts_and_survive_a_concurrent_writer(tmp_path, monkeypatch):
    for relative in ("flat-1", "kampan/a/s-1", "kampan/b/s-2", "_bez-kampane/a/pilot-1"):
        (tmp_path / relative).mkdir(parents=True)
        (tmp_path / relative / "session.json").write_text(json.dumps({"id": relative}))
    partial = tmp_path / "kampan/b/s-2/session.json"
    partial.write_text('{"id": ')  # Another VM's runner is writing it right now.
    monkeypatch.setattr(collection.time, "sleep", lambda s: partial.write_text(json.dumps({"id": "kampan/b/s-2"})))
    found = {doc["id"] for _, doc in collection.session_records(tmp_path)}
    assert found == {"flat-1", "kampan/a/s-1", "kampan/b/s-2", "_bez-kampane/a/pilot-1"}


# --- campaign with one runner per VM ----------------------------------------------------------

@pytest.fixture
def multi(tmp_path, monkeypatch):
    """Fake capture/audit subprocesses for two VMs; real orchestration, files, archiver and final index. The audit
    writes a real feature archive and the values of a real audit record (scripts/tests/kampan_v5.py audit_values) at
    the time of its capture (one clock for both VMs, kampan_v5.Clock), and finish_corpus is the real one behind a spy
    that records its arguments (harness row B9 "Hotové, keď": the final index is no longer faked; finding F2 of the
    verification of B9a)."""
    from scripts.tests.kampan_v5 import SMALL_GRID, Clock, audit_values
    directory = tmp_path / "multi-campaign"
    for name in ("events", "groups", "attempts", "logs"):
        (directory / name).mkdir(parents=True)
    captures, external = tmp_path / "collections", tmp_path / "external"
    captures.mkdir()
    external.mkdir()
    doc = json.loads(multi_protocol(tmp_path, roles=dict.fromkeys(("train", "dev", "calibration", "test_benign"), 2),
                                    min_free_gib=0, replacement=dict(REPLACEMENT)).read_text())
    doc["scenarios"] = {"quiet": doc["scenarios"]["quiet"]}
    doc.update(SMALL_GRID)  # Real archives of 96 rows, not 720 (kampan_v5.SMALL_GRID).
    write_new(directory / "protocol.json", doc)
    p = collection.protocol(directory / "protocol.json")
    rows = collection.plan(p)["sessions"]
    for i, row in enumerate(rows):
        row["session_id"] = f"multi-campaign_{i:02d}_{row['vm']}"
    env = lambda vm: {"kernel": "test-kernel", "machine_id": "machine-" + vm, "stack_sha256": "test-stack"}
    # The current extractor and profile: the production check of the real index compares both with the tree.
    profile, clock = c.tree_hashes(c.ROOT / p["profile"]), Clock()
    per_vm = {}
    for vm in ("a", "b"):
        write_new(directory / f"pilot-{vm}.json", {"synthetic": vm})
        per_vm[vm] = {"guest_environment": env(vm), "pilot_report_sha256": digest(directory / f"pilot-{vm}.json"),
                      "estimated_session_bytes_with_reserve": 100, "estimated_archive_bytes_per_session": 10}
    manifest = {"schema": "hyptcn3/collection-campaign/1", "id": directory.name,
                "workspace": str(c.ROOT), "commit": "test-commit", "sessions": rows,
                "owner": {"name": "test-owner"}, "extractor_sha256": c.extractor_hashes(), "vms": per_vm,
                "protocol_sha256": digest(directory / "protocol.json"),
                "archive_dir": str(external), "archive_root": str(external), "archive_mount": {},
                "planned_capture_hours": len(rows)}
    write_new(directory / "campaign.json", manifest)
    state = {"directory": directory, "manifest": manifest, "p": p, "rows": rows, "captures": captures,
             "calls": [], "boot": {"a": "pilot-a", "b": "pilot-b"}, "reboots": 0, "finished": [],
             "reject": set(), "incomplete": set(), "lose": None, "qemu_restarts": 0}
    qemu = lambda domain: {"pid": len(domain), "start_ticks": 1 + state["qemu_restarts"], "host_boot": "host-boot"}
    monkeypatch.setattr(c, "COLLECTIONS", captures)
    monkeypatch.setattr(c, "BASE", tmp_path)
    for name in ("RETRY_PAUSE_S", "WAIT_POLL_S", "START_GRACE_S"):
        monkeypatch.setattr(c, name, 0)
    monkeypatch.setattr(collection, "qemu_process", qemu)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "test-owner")
    monkeypatch.setattr(collection, "user_command", lambda args: list(map(str, args)))
    monkeypatch.setattr(collection, "guest_identity", lambda p: {**env(p["vm"]), "boot_id": state["boot"][p["vm"]]})
    monkeypatch.setattr(c, "verify_frozen", lambda *a: None)
    monkeypatch.setattr(c, "hold_sleep_inhibitor", lambda: None)
    monkeypatch.setattr(c, "sleep_inhibited", lambda: False)
    monkeypatch.setattr(c, "guard_mount", lambda *a: None)

    def child(command, log, **kw):
        command = list(map(str, command))
        log.write_text("Synthetic test subprocess\n")
        if "reboot" in command:
            vm = command[command.index("--vm") + 1]
            assert command[command.index("--port") + 1] == str(collection.for_vm(p, vm)["port"])
            state["reboots"] += 1
            state["boot"][vm] = f"boot-{vm}-{state['reboots']}"
            return 0
        if "run" in command:
            vm = command[command.index("--vm") + 1]
            sid = command[command.index("--session-id") + 1]
            assert "--mode" not in command and "--attempt" not in command  # Schemas 1 and 2: collection.py run refuses both (package B9a); they are of schema 3.
            row = next(r for r in rows if r["session_id"] == sid.split("-r")[0])
            assert row["vm"] == vm and command[command.index("--pilot-report") + 1].endswith(f"pilot-{vm}.json")
            for key in ("role", "group", "scenario", "seed"):  # A replacement repeats the frozen assignment.
                assert command[command.index("--" + key) + 1] == str(row[key])
            replaces = command[command.index("--replaces") + 1] if "--replaces" in command else None
            assert (replaces is not None) == ("-r" in sid)
            assert command[command.index("--expected-boot-id") + 1] == state["boot"][vm]
            state["calls"].append(("capture", vm, row["group"]))
            src = captures / manifest["id"] / vm / sid
            src.mkdir(parents=True)
            identity = {**env(vm), "boot_id": state["boot"][vm]}
            write_new(src / "session.json", {**row, "session_id": sid, "schema": "hyptcn3/collection-session/2",
                       **({"replaces": replaces} if replaces else {}),
                       "campaign_id": manifest["id"], "commit": manifest["commit"], "measurement_dirty": [],
                       "host_context": {"qemu": qemu(collection.for_vm(p, vm)["domain"])},
                       "protocol_sha256": manifest["protocol_sha256"], "guest_before": identity,
                       "typ": "benign", "collector_sha256": "test-collector", "profile_sha256": profile})
            (src / "raw").mkdir()
            (src / "raw/frame.vmicd").write_bytes(b"synthetic RAM " + sid.encode())
            start, end = clock.take(p)
            if sid in state["incomplete"]:  # The collector failed in the measured phase.
                if state["lose"] == "boot":
                    state["boot"][vm] = "unexpected-reboot"
                if state["lose"] == "qemu":
                    state["qemu_restarts"] += 1
                write_new(src / "end.json", {"completed": False, "measurement_started": True,
                                             "error": "ValueError: collector failed; see capture.log"})
                return 2
            write_new(src / "end.json", {"completed": True, "guest_after": identity, "measurement_started": True,
                                         "measure_start_unix": start, "measure_end_unix": end})
            return 0
        src = Path(command[command.index("audit") + 1])
        report = Path(command[command.index("--out") + 1])
        row = next(r for r in rows if r["session_id"] == src.name.split("-r")[0])
        state["calls"].append(("audit", row["vm"], row["group"]))
        accepted = src.name not in state["reject"]
        values = audit_values(src, read_json(directory / "protocol.json"), directory / "protocol.json", report,
                              extractor=manifest["extractor_sha256"], accepted=accepted,
                              rejection=("timing:gap", "missed sampling slot"))
        assert values["role"] == row["role"]
        write_new(report, {"schema": "hyptcn3/collection-audit/1", "commit": manifest["commit"],
                  "measurement_dirty": [], "values": values})
        return 0 if accepted else 2
    monkeypatch.setattr(c, "run_child", child)
    real_finish = c.finish_corpus

    def finish(directory, manifest, protocol, reports):  # The spy: the call is recorded, then the real index.
        state["finished"].append((manifest["vm"], protocol, list(reports)))
        return real_finish(directory, manifest, protocol, reports)
    monkeypatch.setattr(c, "finish_corpus", finish)
    monkeypatch.setattr(c, "process_identity", lambda pid: {"alive": pid} if pid == os.getpid() else None)
    return state


def vm_state(multi, vm):
    return read_json(multi["directory"] / f"status-{vm}.json")


def run_to_end(multi):
    for _ in range(10):
        for vm in ("a", "b"):
            c.execute(multi["directory"], vm=vm)
        if vm_state(multi, "a")["status"] == vm_state(multi, "b")["status"] == "complete":
            return
    pytest.fail("campaign did not complete")


def test_multi_vm_campaign_keeps_groups_roles_and_layout_per_vm(multi):
    run_to_end(multi)
    directory, captures, manifest = multi["directory"], multi["captures"], multi["manifest"]
    assert len([call for call in multi["calls"] if call[0] == "capture"]) == len(multi["rows"]) == 8
    assert multi["reboots"] == 8  # One boot per group.
    for row in multi["rows"]:
        session = captures / manifest["id"] / row["vm"] / row["session_id"]
        assert read_json(session / "session.json")["vm"] == row["vm"]
        assert os.readlink(session / "raw") == str(Path(manifest["archive_dir"]) / "collections" / row["vm"]
                                                   / row["session_id"] / "raw")
        group = read_json(directory / "groups" / (row["group"] + ".json"))
        assert (group["vm"], group["domain"]) == (row["vm"], collection.for_vm(multi["p"], row["vm"])["domain"])
    assert not (directory / "status.json").exists() and not list(captures.glob("*/session.json"))
    boots = {vm: {read_json(g)["identity"]["boot_id"] for g in (directory / "groups").glob("*.json")
                  if read_json(g).get("vm") == vm} for vm in ("a", "b")}
    assert len(boots["a"]) == len(boots["b"]) == 4 and not boots["a"] & boots["b"]
    # One index over both VMs, built once, in plan order, from the protocol itself (not one VM's view).
    builder, protocol, reports = multi["finished"][0]
    assert builder == "a" and all(later[1:] == (protocol, reports) for later in multi["finished"])
    assert "vm" not in protocol and len(reports) == len(set(reports)) == 8
    assert [read_json(r)["values"]["session_dir"].rsplit("/", 1)[1] for r in reports] \
        == [row["session_id"] for row in multi["rows"]]
    # VM b archived its share first and only recorded that; the campaign completed with VM a's last session.
    events = [read_json(e) for e in sorted((directory / "events").glob("*.json"))]
    assert [(e["vm"], e["stage"]) for e in events if e["status"] == "complete"][:2] \
        == [("b", "vm-complete"), ("a", "complete")]
    calls = list(multi["calls"])
    run_to_end(multi)
    assert multi["calls"] == calls


def test_later_role_waits_for_earlier_roles_on_the_other_vm(multi):
    c.execute(multi["directory"], vm="a")
    assert [call for call in multi["calls"] if call[0] == "capture"] == [("capture", "a", "train-1")]
    state = vm_state(multi, "a")
    assert (state["status"], state["stage"]) == ("stopped", "between-sessions")
    assert "VM b has not finished the roles before dev" in state["message"]
    run_to_end(multi)
    order = [call[2].rsplit("-", 1)[0] for call in multi["calls"] if call[0] == "capture"]
    roles = list(multi["p"]["roles"])
    assert [roles.index(role) for role in order] == sorted(roles.index(role) for role in order)


def test_runner_needs_its_vm_and_cannot_take_another_vms_group(multi):
    with pytest.raises(ValueError, match="--vm is one of: a, b"):
        c.execute(multi["directory"])
    with pytest.raises(ValueError, match="no VM c"):
        c.execute(multi["directory"], vm="c")
    c.execute(multi["directory"], vm="a")
    manifest, p = c.vm_view(*c.load_campaign(multi["directory"]), "b")
    row = next(r for r in multi["rows"] if r["vm"] == "a")
    with pytest.raises(ValueError, match="another VM"):
        c.ensure_group(multi["directory"], manifest, p, {**row, "vm": "b"})


def test_second_runner_of_the_same_vm_is_refused_but_not_the_other_vm(multi):
    with collection.collection_lock(multi["captures"], "hyptcn-lab"):
        with pytest.raises(BlockingIOError):
            c.execute(multi["directory"], vm="a")
        c.execute(multi["directory"], vm="b")
    assert ("capture", "b", "train-2") in multi["calls"] and not (multi["directory"] / "status-a.json").exists()


def test_audits_and_archives_are_serialized_across_vms(multi, monkeypatch):
    holder = os.open(multi["captures"] / ".audit.lock", os.O_CREAT | os.O_RDWR, 0o644)
    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)  # The other VM's audit or archive is running.
    waits = []

    def sleep(seconds):
        assert not any(call[0] == "audit" for call in multi["calls"])  # Nothing audited while it is held.
        waits.append(vm_state(multi, "a")["stage"])
        if len(waits) == 3:
            fcntl.flock(holder, fcntl.LOCK_UN)
    monkeypatch.setattr(c.time, "sleep", sleep)
    c.execute(multi["directory"], vm="a", stop_after=1)
    os.close(holder)
    assert waits == ["audit-wait"] * 3
    assert multi["calls"] == [("capture", "a", "train-1"), ("audit", "a", "train-1")]
    with c.audit_lock(multi["directory"], vm="a"):  # Held during the block, released after it.
        with pytest.raises(BlockingIOError):
            fcntl.flock(os.open(multi["captures"] / ".audit.lock", os.O_RDWR), fcntl.LOCK_EX | fcntl.LOCK_NB)


def locked(multi):
    """Whether something holds the audit lock: a try without waiting, from a descriptor of its own."""
    fd = os.open(multi["captures"] / ".audit.lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def capture(command):
    """The command is a capture (collection.py run), not a reboot."""
    argv = list(map(str, command))
    return "run" in argv and "reboot" not in argv


@pytest.mark.parametrize("guard_s, kept", [(-10**9, False), (10**9, True)])
def test_a_runner_keeps_the_audit_lock_from_its_archive_over_the_start_of_its_next_capture(multi, monkeypatch,
                                                                                         guard_s, kept):
    """START_RULE (package B26, Q124): after the archive of its first session VM a still holds the audit lock when its
    next capture starts, so that no audit of VM b can begin; the run's guard lets it go once warmup_s + START_GUARD_S
    passed (kept while they have not), and the end of the run leaves it free. VM b's train group goes first, so that
    VM a waits for no role."""
    directory, child, seen = multi["directory"], c.run_child, []
    c.execute(directory, vm="b")  # Its train group; it stops before dev, since VM a has not finished train.

    def run_child(command, log, **kw):
        if capture(command):
            held = locked(multi)
            kw["guard"]()
            seen.append((held, locked(multi)))
        return child(command, log, **kw)
    monkeypatch.setattr(c, "run_child", run_child)
    monkeypatch.setattr(c, "START_GUARD_S", guard_s)
    c.execute(directory, vm="a", stop_after=2)
    assert seen == [(False, False), (True, kept)]
    assert [call[2] for call in multi["calls"] if call[:2] == ("capture", "a")] \
        == [row["group"] for row in multi["rows"] if row["vm"] == "a"][:2]
    assert not locked(multi)


def test_a_runner_lets_the_kept_lock_go_before_it_waits_for_the_roles_of_the_other_vm(multi, monkeypatch):
    """START_RULE with ORDER_RULE (package B26, Q124): VM a keeps the lock from the archive of train-1 up to its wait
    for VM b's train group and lets it go before the first pause of that wait, since VM b needs the lock to finish
    that group (a runner that waited holding it would never be let go)."""
    directory, update, seen = multi["directory"], c.update_state, []
    c.update_state(directory, vm="b", status="running", stage="capture", pid=os.getpid(),
                   process_identity={"alive": os.getpid()})  # VM b runs, so VM a waits for its train group.

    def spy(directory, **values):
        if values.get("vm") == "a" and values.get("stage") == "role-wait":
            seen.append(("role-wait", locked(multi)))
        return update(directory, **values)

    def sleep(seconds):
        seen.append(("pause", locked(multi)))
        c.request_stop(directory, "a")  # Ends the wait: the runner honors it before its next capture.
    monkeypatch.setattr(c, "update_state", spy)
    monkeypatch.setattr(c.time, "sleep", sleep)
    c.execute(directory, vm="a")
    assert seen == [("role-wait", True), ("pause", False)]
    assert vm_state(multi, "a")["stage"] == "between-sessions" and not locked(multi)


def test_a_runner_lets_the_kept_lock_go_when_its_next_capture_fails(multi, monkeypatch):
    """START_RULE (package B26, Q124): a capture that fails while its runner keeps the lock from the archive before it
    ends the run with its error, and the lock is free again."""
    directory, child, seen = multi["directory"], c.run_child, []
    c.execute(directory, vm="b")

    def run_child(command, log, **kw):
        if capture(command):
            seen.append(locked(multi))
            if len(seen) == 2:
                raise RuntimeError("the capture child failed")
        return child(command, log, **kw)
    monkeypatch.setattr(c, "run_child", run_child)
    with pytest.raises(RuntimeError, match="^the capture child failed$"):
        c.execute(directory, vm="a")
    assert seen == [False, True] and not locked(multi)


def test_capacity_counts_what_the_other_vm_still_writes(multi, monkeypatch):
    directory = multi["directory"]
    manifest, p = c.vm_view(*c.load_campaign(directory), "a")
    free = {"value": 0}
    monkeypatch.setattr(c.shutil, "disk_usage", lambda path: SimpleNamespace(free=free["value"]))
    mine = sum(r["vm"] == "a" for r in multi["rows"])
    free["value"] = 199  # 100 for this VM's session + 100 the other VM may still write.
    with pytest.raises(ValueError, match="working space"):
        c.capacity_guard(manifest, p, mine, directory)
    free["value"] = 200
    c.capacity_guard(manifest, p, mine, directory)
    # The other VM's current session already holds 60 bytes of RAM images.
    other = [r for r in multi["rows"] if r["vm"] == "b"]
    raw = c.session_dir(manifest, other[0]) / "raw"
    raw.mkdir(parents=True)
    (raw / "frame.vmicd").write_bytes(b"x" * 60)
    free["value"] = 140
    c.capacity_guard(manifest, p, mine, directory)
    free["value"] = 139
    with pytest.raises(ValueError, match="working space"):
        c.capacity_guard(manifest, p, mine, directory)
    # Archive disk: 10 bytes for every session not archived yet, on both VMs.
    free["value"] = 10 * len(multi["rows"]) + 100
    c.capacity_guard(manifest, p, mine, directory)
    for row in other:  # The other VM is finished: only this VM's session counts.
        write_new(directory / "attempts" / (row["session_id"] + ".done.json"), {})
    free["value"] = 100
    c.capacity_guard(manifest, p, mine, directory)
    free["value"] = 99
    with pytest.raises(ValueError, match="working space"):
        c.capacity_guard(manifest, p, mine, directory)


def test_stop_request_reaches_each_running_vm(multi, monkeypatch):
    directory = multi["directory"]
    for vm in ("a", "b"):
        c.update_state(directory, vm=vm, status="running", stage="capture", pid=os.getpid(),
                       process_identity={"alive": os.getpid()})
    c.request_stop(directory, "b")
    assert (directory / "stop-request-b.json").exists() and not (directory / "stop-request-a.json").exists()
    assert c.take_stop_request(directory, "b") and not c.take_stop_request(directory, "a")
    c.request_stop(directory)
    assert c.take_stop_request(directory, "a") and c.take_stop_request(directory, "b")
    assert not (directory / "stop-request.json").exists()
    assert set(c.status(directory)["vms"]) == {"a", "b"}


def test_per_vm_names_of_campaign_files_and_pilots(multi, tmp_path):
    assert c.vm_file("status.json", None) == "status.json" and c.vm_file("status.json", "b") == "status-b.json"
    assert c.vm_unit(None) == "hyptcn-collection.service" and c.vm_unit("b") == "hyptcn-collection-b.service"
    assert c.frozen_files(multi["manifest"]) == ["campaign.json", "protocol.json", "plan.json",
                                                 "pilot-a.json", "pilot-b.json"]
    assert c.frozen_files({}) == ["campaign.json", "protocol.json", "plan.json", "pilot.json"]
    assert c.session_dir({"id": "k"}, {"session_id": "s"}) == c.COLLECTIONS / "s"
    assert c.archive_dest({"archive_dir": "/x"}, {"session_id": "s"}) == Path("/x/collections/s")
    single = collection.protocol(collection.DEFAULT)
    assert c.pilot_reports(single, [Path("p.json")]) == {None: Path("p.json")}
    assert c.pilot_reports(multi["p"], ["b=pb.json", "a=pa.json"]) == {"a": Path("pa.json"), "b": Path("pb.json")}
    for values in (["pa.json"], ["a=pa.json"], ["a=pa.json", "a=x.json"], ["a=pa.json", "b=pb.json", "c=pc.json"]):
        with pytest.raises(ValueError, match="one accepted pilot per VM"):
            c.pilot_reports(multi["p"], values)
    path = multi["directory"] / "pilot-b.json"
    path.write_text(json.dumps({"synthetic": "changed"}))
    with pytest.raises(ValueError, match="plan or frozen"):
        c.load_campaign(multi["directory"])


# --- pre-registered replacement of audit-rejected sessions --------------------------------------

@pytest.mark.parametrize("rule", [{"max_per_campaign": 2}, {"same": ["vm", "role", "scenario"]},
                                  {**REPLACEMENT, "covers": []}, {**REPLACEMENT, "covers": ["anything"]},
                                  {**REPLACEMENT, "covers": "audit_rejected"},
                                  {**REPLACEMENT, "covers": ["audit_rejected", "audit_rejected"]},
                                  {**REPLACEMENT, "max_per_campaign": -1}, {**REPLACEMENT, "max_per_campaign": "2"},
                                  {**REPLACEMENT, "same": ["vm", "role"]}, {**REPLACEMENT, "extra": 1}, None])
def test_protocol_rejects_unclear_replacement_rules(tmp_path, rule):
    with pytest.raises(ValueError, match="invalid replacement rule"):
        collection.protocol(multi_protocol(tmp_path, replacement=rule))
    collection.protocol(multi_protocol(tmp_path, replacement={**REPLACEMENT, "note": "B5"}))
    collection.protocol(multi_protocol(tmp_path, None, replacement=dict(REPLACEMENT)))  # Single VM as well.
    assert "replacement" not in collection.protocol(collection.DEFAULT)  # Old protocols: nothing is replaced.


def session_ids(multi, kind="capture"):
    return [call for call in multi["calls"] if call[0] == kind]


def test_rejected_session_is_replaced_by_the_same_assignment_in_the_same_boot(multi):
    directory, manifest = multi["directory"], multi["manifest"]
    rejected = next(r for r in multi["rows"] if r["vm"] == "b")  # train-2 on VM b
    multi["reject"].add(rejected["session_id"])
    run_to_end(multi)
    replacement = rejected["session_id"] + "-r1"
    record = read_json(directory / "attempts" / (rejected["session_id"] + ".rejected.json"))
    assert record["reasons"] == ["missed sampling slot"] and record["replacement"] == replacement
    assert (record["vm"], record["role"], record["group"], record["scenario"], record["seed"]) \
        == tuple(rejected[k] for k in ("vm", "role", "group", "scenario", "seed"))
    assert (record["replacements_before"], record["max_per_campaign"]) == (0, 2)
    assert multi["reboots"] == 8  # No extra boot: the group is still one boot of one VM.
    old = read_json(c.session_dir(manifest, rejected) / "session.json")
    new = read_json(c.session_dir(manifest, {**rejected, "session_id": replacement}) / "session.json")
    assert new["replaces"] == rejected["session_id"] and "replaces" not in old
    for key in ("vm", "role", "group", "scenario", "seed", "guest_before"):
        assert new[key] == old[key]
    # The replacement ran right after the rejected session, before any other session of that VM.
    captures = [call[2] for call in session_ids(multi) if call[1] == "b"]
    assert captures[:2] == [rejected["group"]] * 2 and len(session_ids(multi)) == 9
    # Rejected data is archived and kept, but has no checkpoint and is in no index; its replacement is.
    assert (c.session_dir(manifest, rejected) / "raw").is_symlink()
    assert not (directory / "attempts" / (rejected["session_id"] + ".done.json")).exists()
    _, _, reports = multi["finished"][0]
    indexed = [Path(read_json(r)["values"]["session_dir"]).name for r in reports]
    assert rejected["session_id"] not in indexed and replacement in indexed and len(indexed) == 8
    assert all(read_json(r)["values"]["accepted"] for r in reports)
    # Every rejection is in the status with its cause.
    assert [(r["session"], r["reasons"], r["replacement"]) for r in c.status(directory)["vms"]["b"]["rejections"]] \
        == [(rejected["session_id"], ["missed sampling slot"], replacement)]
    assert c.status(directory)["vms"]["a"]["rejections"] == []
    events = [read_json(e) for e in sorted((directory / "events").glob("*.json"))]
    assert any(e["stage"] == "replacement" and "missed sampling slot" in e["message"] for e in events)
    calls = list(multi["calls"])
    run_to_end(multi)
    assert multi["calls"] == calls


def test_replacements_are_capped_per_campaign_over_all_vms(multi):
    directory = multi["directory"]
    first_a = next(r for r in multi["rows"] if r["vm"] == "a")["session_id"]
    first_b = next(r for r in multi["rows"] if r["vm"] == "b")["session_id"]
    multi["reject"].update({first_a, first_a + "-r1", first_b})  # Third rejection: VM b, nothing left.
    c.execute(directory, vm="a")  # Rejected, replaced, replacement rejected, replaced again (r2), then role wait.
    assert [r["replacement"] for r in c.rejections(directory)] == [first_a + "-r1", first_a + "-r2"]
    for _ in range(2):  # The stop is permanent: a rerun does not capture, audit or replace anything.
        with pytest.raises(ValueError, match="audit rejected session; archived without replacement: missed"):
            c.execute(directory, vm="b")
    last = c.rejections(directory)[-1]
    assert (last["session"], last["replacement"], last["replacements_before"]) == (first_b, None, 2)
    assert len([call for call in session_ids(multi) if call[1] == "b"]) == 1
    assert vm_state(multi, "b")["status"] == "stopped" and "missed sampling slot" in vm_state(multi, "b")["message"]
    assert not multi["finished"]


def freeze_other_rule(multi, rule):
    """The same campaign frozen with another replacement rule (None: no rule at all)."""
    doc = read_json(multi["directory"] / "protocol.json")
    doc.pop("replacement")
    if rule is not None:
        doc["replacement"] = rule
    (multi["directory"] / "protocol.json").write_text(json.dumps(doc))
    manifest = read_json(multi["directory"] / "campaign.json")
    manifest["protocol_sha256"] = digest(multi["directory"] / "protocol.json")
    (multi["directory"] / "campaign.json").write_text(json.dumps(manifest))
    multi["manifest"]["protocol_sha256"] = manifest["protocol_sha256"]


def test_no_rule_means_no_replacement(multi):
    freeze_other_rule(multi, None)
    first = multi["rows"][0]["session_id"]
    multi["reject"].add(first)
    with pytest.raises(ValueError, match="archived without replacement"):
        c.execute(multi["directory"], vm="a")
    record, = c.rejections(multi["directory"])
    assert (record["session"], record["replacement"], record["max_per_campaign"]) == (first, None, 0)


def test_replacement_rule_and_records_are_bound_to_the_frozen_plan(multi):
    directory = multi["directory"]
    first = multi["rows"][0]
    multi["reject"].add(first["session_id"])
    c.execute(directory, vm="a")
    # A record that points anywhere else than the plan's own replacement ID is refused.
    path = directory / "attempts" / (first["session_id"] + ".rejected.json")
    record = read_json(path)
    path.write_text(json.dumps({**record, "replacement": multi["rows"][1]["session_id"]}))
    with pytest.raises(ValueError, match="does not match the frozen plan"):
        c.execute(directory, vm="a")
    path.write_text(json.dumps(record))
    # Raising the limit after the freeze changes the protocol hash; changing a plan row is detected as before.
    protocol = read_json(directory / "protocol.json")
    protocol["replacement"]["max_per_campaign"] = 99
    (directory / "protocol.json").write_text(json.dumps(protocol))
    with pytest.raises(ValueError, match="plan or frozen"):
        c.load_campaign(directory)


def test_replaced_session_passes_the_corpus_builder(tmp_path):
    """features/dataset.py as it is: one accepted session per group/scenario, one boot per group."""
    from features import dataset
    from features.tests.test_dataset import ROLES, protocol, record  # The roles of its schema-2 protocol.
    audits = [record(tmp_path, role, i) for i, role in enumerate(ROLES)]
    # Same group, scenario and boot under another session ID, captured right after the rejected one
    # (before the next role starts, as the runner does it).
    other = record(tmp_path, "train", .5, boot="train-0")
    assert dataset.build(audits, protocol(), "protocol-test")["complete"]
    assert dataset.build([other, *audits[1:]], protocol(), "protocol-test")["complete"]  # The replacement alone.
    with pytest.raises(ValueError, match="duplicate group/scenario"):  # Both can never be indexed.
        dataset.build([other, *audits], protocol(), "protocol-test")


def test_incomplete_capture_is_replaced_within_the_cap_shared_with_audit_rejections(multi):
    directory, manifest = multi["directory"], multi["manifest"]
    first_a = next(r for r in multi["rows"] if r["vm"] == "a")
    first_b = next(r for r in multi["rows"] if r["vm"] == "b")
    multi["reject"].add(first_a["session_id"])                                       # 1st: rejecting audit on VM a
    multi["incomplete"].update({first_b["session_id"], first_b["session_id"] + "-r1"})  # 2nd and 3rd on VM b
    c.execute(directory, vm="a")
    for _ in range(2):  # The third case finds the shared maximum used up; a rerun captures nothing.
        with pytest.raises(ValueError, match="incomplete capture archived; allocation stopped.*collector failed"):
            c.execute(directory, vm="b")
    records = c.rejections(directory)
    assert [(r["session"], r["cause"], r["replacement"]) for r in records] == [
        (first_a["session_id"], "audit_rejected", first_a["session_id"] + "-r1"),
        (first_b["session_id"], "capture_incomplete", first_b["session_id"] + "-r1"),
        (first_b["session_id"] + "-r1", "capture_incomplete", None)]
    assert records[1]["reasons"] == ["ValueError: collector failed; see capture.log"] and "audit" not in records[1]
    assert "audit_sha256" in records[0] and "used up" in records[2]["not_replaced"]
    assert [r["replacements_before"] for r in records] == [0, 1, 2]
    assert multi["reboots"] == 2 and len(session_ids(multi)) == 4  # Replacements ran in their group's boot.
    assert not any(call[1] == "b" for call in session_ids(multi, "audit"))  # An incomplete capture is not audited.
    replaced = c.session_dir(manifest, {**first_b, "session_id": first_b["session_id"] + "-r1"})
    assert read_json(replaced / "session.json")["replaces"] == first_b["session_id"]
    assert (c.session_dir(manifest, first_b) / "raw").is_symlink() and (replaced / "raw").is_symlink()  # Archived.
    shown = c.status(directory)["vms"]["b"]["rejections"]
    assert [(r["cause"], r["replacement"] is None) for r in shown] == [("capture_incomplete", False),
                                                                      ("capture_incomplete", True)]
    assert "used up" in shown[1]["not_replaced"] and shown[0]["reasons"] == records[1]["reasons"]
    events = [read_json(e) for e in sorted((directory / "events").glob("*.json"))]
    assert any(e["stage"] == "replacement" and e["message"].startswith("capture_incomplete (ValueError: collector")
               for e in events)


def test_replaced_incomplete_capture_does_not_block_the_campaign(multi):
    first_b = next(r for r in multi["rows"] if r["vm"] == "b")
    multi["incomplete"].add(first_b["session_id"])
    run_to_end(multi)
    indexed = [Path(read_json(r)["values"]["session_dir"]).name for r in multi["finished"][0][2]]
    assert first_b["session_id"] not in indexed and first_b["session_id"] + "-r1" in indexed and len(indexed) == 8
    assert multi["reboots"] == 8


@pytest.mark.parametrize("lost", ["boot", "qemu"])
def test_incomplete_capture_is_not_replaced_when_the_group_boot_is_gone(multi, lost):
    directory = multi["directory"]
    first = multi["rows"][0]
    multi["incomplete"].add(first["session_id"])
    multi["lose"] = lost  # The guest rebooted, or QEMU was restarted, during the capture.
    with pytest.raises(ValueError, match="incomplete capture archived; allocation stopped"):
        c.execute(directory, vm="a")
    record, = c.rejections(directory)
    assert (record["cause"], record["replacement"], record["replacements_before"]) == ("capture_incomplete", None, 0)
    assert ("guest boot" if lost == "boot" else "VM process") in record["not_replaced"]
    assert len(session_ids(multi)) == 1 and multi["reboots"] == 1  # No capture in another boot, no new boot.
    with pytest.raises(ValueError, match="incomplete capture archived"):
        c.execute(directory, vm="a")
    assert len(session_ids(multi)) == 1


def test_guest_that_cannot_be_reached_is_not_replaced(multi, monkeypatch):
    first = multi["rows"][0]
    multi["incomplete"].add(first["session_id"])
    import subprocess
    real = collection.guest_identity

    def identity(p):  # Reachable for the group preflight, gone when the replacement is decided.
        if (c.session_dir(multi["manifest"], first) / "end.json").exists():
            raise subprocess.CalledProcessError(1, "labctl")
        return real(p)
    monkeypatch.setattr(collection, "guest_identity", identity)
    with pytest.raises(ValueError, match="incomplete capture archived"):
        c.execute(multi["directory"], vm="a")
    assert "guest identity unavailable" in c.rejections(multi["directory"])[0]["not_replaced"]


def test_rule_without_covers_replaces_audit_rejections_only(multi):
    freeze_other_rule(multi, {"max_per_campaign": 2, "same": ["vm", "role", "scenario"]})
    directory = multi["directory"]
    first_a = next(r for r in multi["rows"] if r["vm"] == "a")["session_id"]
    first_b = next(r for r in multi["rows"] if r["vm"] == "b")["session_id"]
    multi["incomplete"].add(first_a)
    multi["reject"].add(first_b)
    with pytest.raises(ValueError, match="incomplete capture archived; allocation stopped, no automatic replacement"):
        c.execute(directory, vm="a")
    record, = c.rejections(directory)
    assert (record["cause"], record["replacement"]) == ("capture_incomplete", None)
    assert "no replacement rule for this cause" in record["not_replaced"]
    c.execute(directory, vm="b")  # A rejecting audit is still replaced, as before "covers" existed.
    assert [(r["cause"], r["replacement"]) for r in c.rejections(directory, "b")] == [
        ("audit_rejected", first_b + "-r1")]


def test_clone_refuses_to_shrink_a_larger_source(tmp_path, monkeypatch):
    lab = labctl.Lab(domain="hyptcn-lab-b", vm="b", port=18081)
    with pytest.raises(RuntimeError, match="refusing to shrink"):
        fake_clone(tmp_path, monkeypatch, lab, source_size=40 << 30)
    assert not (tmp_path / "vms/hyptcn-lab-b.qcow2").exists()


def _started(monkeypatch, lab, root_bytes):
    commands = []
    monkeypatch.setattr(lab, "owned", lambda: None)
    monkeypatch.setattr(lab, "virsh", lambda *a: "running")
    monkeypatch.setattr(lab, "wait", lambda: None)

    def guest(command, **kw):
        commands.append(command)
        return f"{root_bytes}\n" if command == labctl.GROW_ROOT else ""
    monkeypatch.setattr(lab, "guest", guest)
    lab.start()
    return commands


def test_named_vm_grows_root_on_start_and_checks_its_size(monkeypatch):
    lab = labctl.Lab(domain="hyptcn-lab-a", vm="a", port=18080)
    assert labctl.GROW_ROOT in _started(monkeypatch, lab, 21_000_000_000)
    with pytest.raises(RuntimeError, match="expected about 20 GiB"):
        _started(monkeypatch, labctl.Lab(domain="hyptcn-lab-b", vm="b", port=18081), 2_900_000_000)


def test_single_vm_start_does_not_touch_the_disk(monkeypatch):
    assert labctl.GROW_ROOT not in _started(monkeypatch, labctl.Lab(), 1)


def test_agent_uses_long_timeout_and_retries_only_idempotent_commands(monkeypatch):
    import subprocess
    lab = labctl.Lab(domain="hyptcn-lab-b", vm="b", port=18081)
    calls = []

    def run(args, **kw):
        calls.append((list(args), kw.get("timeout")))
        if len(calls) == 1:
            raise subprocess.CalledProcessError(1, args, "", "agent didn't respond")
        return subprocess.CompletedProcess(args, 0, json.dumps({"return": {"exited": False}}), "")
    monkeypatch.setattr(labctl, "run", run)
    monkeypatch.setattr(labctl.time, "sleep", lambda s: None)
    assert lab.agent("guest-exec-status", {"pid": 1}) == {"exited": False}
    assert len(calls) == 2
    args, timeout = calls[0]
    assert args[args.index("--timeout") + 1] == str(labctl.AGENT_TIMEOUT_S) and timeout > labctl.AGENT_TIMEOUT_S
    calls.clear()
    with pytest.raises(subprocess.CalledProcessError):
        lab.agent("guest-file-read", {"handle": 1, "count": 1})
    assert len(calls) == 1


def test_audit_runs_in_a_capped_low_priority_scope_as_root(monkeypatch):
    from scripts import collection
    monkeypatch.setattr(collection.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(collection.os, "geteuid", lambda: 0)
    command = collection.background_command(["python3", "audit"])
    assert command[:3] == ["systemd-run", "--scope", "--quiet"]
    assert "MemoryHigh=3G" in command and "MemorySwapMax=0" in command and "CPUWeight=20" in command
    assert command[command.index("--") + 1:] == ["nice", "-n", "19", "ionice", "-c", "2", "-n", "7",
                                                 "python3", "audit"]
    monkeypatch.setattr(collection.os, "geteuid", lambda: 1000)
    assert collection.background_command(["x"])[0] == "nice"


def test_digest_releases_page_cache_of_large_files(tmp_path, monkeypatch):
    from scripts import collection
    seen = []
    monkeypatch.setattr(collection.os, "posix_fadvise", lambda fd, a, b, advice: seen.append(advice))
    big, small = tmp_path / "big", tmp_path / "small"
    big.write_bytes(b"\0" * (collection.DROP_CACHE_MIN + 1))
    small.write_bytes(b"x")
    collection.digest(small)
    assert seen == []
    collection.digest(big)
    assert seen == [collection.os.POSIX_FADV_DONTNEED]


def test_four_groups_per_role_of_the_v5_shape_keep_the_time_order_without_deadlock(tmp_path):
    """ORDER_RULE (B6a F7, PRE_B9; package B9a): two runners of a plan of the v5 shape with 4 groups in every role, each
    taking its VM's sessions in plan order and waiting while the other VM has an unfinished session of a lower time
    rank (campaign.earlier_roles), finish all 60 sessions, and neither starts a session while the other VM still has
    one of a lower rank. Ranked by the order of the protocol's roles they deadlocked at the first test_controls group
    of each VM (a plan of 1 to 3 groups per role does not)."""
    from scripts import protocol_v5
    from scripts.tests.test_campaign import v5_protocol
    (tmp_path / "source").mkdir()
    p = collection.protocol(v5_protocol(tmp_path / "source" / "protocol.json",
                                        roles=dict.fromkeys(protocol_v5.ROLES, 4)))
    rows = protocol_v5.plan(p, mode="campaign")["sessions"]
    for i, row in enumerate(rows):
        row["session_id"] = f"poradie_{i:03d}_{row['vm']}"
    directory = tmp_path / "campaign"
    (directory / "attempts").mkdir(parents=True)
    manifest = {"sessions": rows}
    queues = {vm: [r for r in rows if r["vm"] == vm] for vm in ("a", "b")}
    rank, done = protocol_v5.TIME_RANK, []
    while queues["a"] or queues["b"]:
        moved = False
        for vm, other in (("a", "b"), ("b", "a")):
            if queues[vm] and not c.earlier_roles(directory, manifest, p, queues[vm][0]):
                row = queues[vm].pop(0)
                assert all(rank[r["role"]] >= rank[row["role"]] for r in queues[other]), row["session_id"]
                write_new(directory / "attempts" / (row["session_id"] + ".done.json"), {})
                done.append(row["session_id"])
                moved = True
        assert moved, f"the runners deadlock: VM a at {queues['a'][0]['group']}, VM b at {queues['b'][0]['group']}"
    assert sorted(done) == sorted(r["session_id"] for r in rows) and len(done) == 60
