"""Inputs of the collector's walk of init_task.tasks (package F): labctl anchor (ANCHOR_RULE) and
collection.tasks_walk_inputs (TASKS_WALK_RULE). No guest: the agent's reply and the profile are made here."""
from types import SimpleNamespace

import pytest

from scripts import collection, labctl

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
