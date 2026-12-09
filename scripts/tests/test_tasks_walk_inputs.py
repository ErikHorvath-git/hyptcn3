"""Inputs of the collector's walk of init_task.tasks (package F): labctl anchor (ANCHOR_RULE) and
collection.tasks_walk_inputs (TASKS_WALK_RULE). No guest: the agent's reply and the profile are made here."""
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import collection, collection_logs, labctl

BOOT = "5c5aaabc-9c0f-423e-8b5a-0d743bf54d46"
KALLSYMS = ("ffffffffa1000000 T _text\n"
            "ffffffffa2312ce0 D page_offset_base\n"
            "ffffffffa2a1aa40 D init_task\n")
IOMEM = "  37000000-37e00b51 : Kernel code\n"
OFFSETS = {"tasks": 0x4a8, "pid": 0x5a0, "tgid": 0x5a4, "comm": 0x750, "mm": 0x4f8}


def anchor(text):
    fake = SimpleNamespace(guest=lambda command: text, ANCHOR_SYMBOLS=labctl.Lab.ANCHOR_SYMBOLS)
    return labctl.Lab.anchor(fake)


def test_anchor_reads_symbols_and_kernel_code():
    assert anchor(BOOT + "\n" + KALLSYMS + IOMEM) == {
        "boot_id": BOOT, "kernel_code_pa": 0x37000000, "text_va": 0xffffffffa1000000,
        "init_task_va": 0xffffffffa2a1aa40, "page_offset_base_va": 0xffffffffa2312ce0}


@pytest.mark.parametrize("text", [
    BOOT + "\n" + KALLSYMS,                                        # no 'Kernel code'
    BOOT + "\n" + KALLSYMS.replace("ffffffffa2a1aa40", "0000000000000000") + IOMEM,  # kptr_restrict
    BOOT + "\n" + "\n".join(KALLSYMS.splitlines()[:2]) + "\n" + IOMEM,  # init_task missing
    BOOT + "\n" + KALLSYMS + "ffffffffa2a1aa40 D init_task\n" + IOMEM,  # twice
    BOOT + "\n" + KALLSYMS + IOMEM + IOMEM,                        # two 'Kernel code' lines
    "",
])
def test_anchor_refuses_what_it_cannot_tell(text):
    with pytest.raises(RuntimeError):
        anchor(text)


class Profile:
    def __init__(self, offsets):
        self.offsets = offsets

    def member(self, struct_name, field):
        assert struct_name == "task_struct"
        return self.offsets.get(field)


@pytest.fixture
def profile(monkeypatch):
    holder = {"offsets": dict(OFFSETS)}
    monkeypatch.setattr("guestparse.profile.Profile.from_dir", classmethod(lambda cls, d: Profile(holder["offsets"])))
    return holder


def test_inputs_translate_the_kernel_image_linearly(profile):
    walk = collection.tasks_walk_inputs(anchor(BOOT + "\n" + KALLSYMS + IOMEM), "/nowhere")
    c = walk["config"]
    assert c["init_task_va"] == 0xffffffffa2a1aa40
    assert c["init_task_pa"] == 0xffffffffa2a1aa40 - 0xffffffffa1000000 + 0x37000000
    assert c["page_offset_base_pa"] == 0xffffffffa2312ce0 - 0xffffffffa1000000 + 0x37000000
    assert {k: c["off_" + k] for k in OFFSETS} == OFFSETS
    assert c["limit"] == collection.TASKS_WALK_LIMIT and c["max_attempts"] == collection.TASKS_WALK_ATTEMPTS == 3
    pairs = dict(pair.split("=") for pair in walk["env"].split())
    assert pairs["enabled"] == "true" and pairs["init_task_pa"] == hex(c["init_task_pa"])
    assert pairs["off_comm"] == str(0x750) and pairs["max_attempts"] == "3"


def test_inputs_refuse_a_missing_offset(profile):
    del profile["offsets"]["mm"]
    with pytest.raises(ValueError, match="task_struct.mm"):
        collection.tasks_walk_inputs(anchor(BOOT + "\n" + KALLSYMS + IOMEM), "/nowhere")


@pytest.mark.parametrize("broken", [None, {}, {"boot_id": BOOT}, {"boot_id": BOOT, "kernel_code_pa": 0, "text_va": 1,
                                                                   "init_task_va": 1, "page_offset_base_va": 1}])
def test_inputs_refuse_an_incomplete_anchor(profile, broken):
    with pytest.raises(ValueError):
        collection.tasks_walk_inputs(broken, "/nowhere")


def test_env_passes_the_capture_scripts_whitelist(profile):
    """scripts/lab_capture.sh accepts only these keys and values of the form true, 0x<hex> or a decimal."""
    import re
    walk = collection.tasks_walk_inputs(anchor(BOOT + "\n" + KALLSYMS + IOMEM), "/nowhere")
    allowed = re.compile(r"^(enabled|init_task_va|init_task_pa|page_offset_base_pa|off_tasks|off_pid|off_tgid|"
                         r"off_comm|off_mm|limit|max_attempts)=(true|0x[0-9a-f]+|[0-9]+)$")
    assert all(allowed.match(pair) for pair in walk["env"].split())


COLLECTOR = Path(__file__).resolve().parents[2] / "vmicollect/build/vmicollect"


@pytest.mark.skipif(not COLLECTOR.exists(), reason="vmicollect is not built (make -C vmicollect)")
def test_a_failed_walk_is_no_warning_the_log_audit_would_refuse(tmp_path, profile):
    """The finding of the twelfth G0 verification: a walk that does not close after max_attempts must not leave a
    WARN in collect.log, since the log audit (collection_logs.collector) refuses a session for every warning that
    audit.warnings_allowed does not name; the failed walk is recorded in the sidecar and the row falls back to the
    rules over the snapshot. The real collector with the file backend over a zero image: the walk never closes."""
    import json
    image = tmp_path / "mem.img"
    image.write_bytes(bytes(16 << 20))
    out = tmp_path / "out"
    walk = collection.tasks_walk_inputs(anchor(BOOT + "\n" + KALLSYMS + IOMEM), "/nowhere")["env"]
    command = [str(COLLECTOR), "run", "-o", "vm.backend=file", "-o", f"vm.image_path={image}", "-o", f"output.dir={out}",
               "-o", "output.writer=delta", "-o", "output.hash=sha256", "-o", "output.fsync=false",
               "-o", "output.mlock=false", "-o", "features.enable=true", "-o", "features.entropy=true",
               "-o", "features.bin_bytes=16777216", "-o", "schedule.interval_s=1", "-o", "schedule.max_cycles=2",
               *[arg for pair in walk.split() for arg in ("-o", "tasks_walk." + pair)]]
    run = subprocess.run(command, capture_output=True, text=True, timeout=120)
    log = run.stdout + run.stderr
    assert run.returncode == 0, log[-2000:]
    sidecars = [json.loads(p.read_text()) for p in sorted(out.glob("*.json"))]
    sidecars = [d for d in sidecars if d.get("schema") == "vmicollect/1"]
    assert sidecars and all(d["tasks_walk"]["consistent"] is False for d in sidecars)
    assert all(len(d["tasks_walk"]["attempts"]) == 3 for d in sidecars)
    lines = [(line, *collection_logs.collector_line(line)) for line in log.splitlines()]
    warnings = [line for line, level, _ in lines if level == "WARN" or level is None and re.search(r"\sWARN\s", line)]
    assert warnings == []
    assert any("tasks_walk: zoznam procesov sa neuzavrel" in line for line in log.splitlines())


def test_a_session_refuses_an_anchor_of_another_boot(profile):
    """Finding of the twelfth G0 verification: the boot check of capture_session had no test."""
    a = anchor(BOOT + "\n" + KALLSYMS + IOMEM)
    walk = collection.tasks_walk_for_session(a, "/nowhere", {"guest_before": {"boot_id": BOOT}})
    assert walk["anchor"]["boot_id"] == BOOT
    with pytest.raises(ValueError, match="another boot|of boot"):
        collection.tasks_walk_for_session(a, "/nowhere", {"guest_before": {"boot_id": "another-boot"}})


@pytest.mark.parametrize("pairs, refused", [
    ("enabled=true", False), ("off_comm=1872 init_task_pa=0x1000", False),
    ("foo=1", True), ("off_comm=$(id)", True), ("off_comm=*", True), ("enabled=true;id", True), ("limit=0XFF", True),
])
def test_the_capture_scripts_whitelist(tmp_path, pairs, refused):
    """Finding of the twelfth G0 verification: scripts/lab_capture.sh itself, not a regex mirrored in Python. As a
    user without root a refused pair stops the script before its root check; an accepted one reaches that check."""
    import os
    if os.geteuid() == 0:
        pytest.skip("the root check would pass")
    root = Path(__file__).resolve().parents[2]
    env = dict(os.environ, VMIC_TASKS_WALK=pairs, VMIC_OUT=str(tmp_path / "out"))
    run = subprocess.run(["bash", str(root / "scripts/lab_capture.sh"), "1"], cwd=root, env=env, capture_output=True,
                         text=True, timeout=60)
    assert run.returncode == 2
    assert ("VMIC_TASKS_WALK: refused pair" in run.stderr) == refused
    assert ("eBPF requires root" in run.stderr) == (not refused)
