"""
Testy vrstvy dociatania zoznamu procesov (balik F, LAYER_RULE v guestparse/view.py).

Zberac po snimke prejde init_task.tasks sam (vmicollect tasks_walk) a zapise
vysledok do sidecaru. processes(layer=...) ho uprednostni, ked sa prechod
uzavrel a page_offset_base sedi so snimkou; kazdy uzol porovna so strankou
svojho task_struct v snimke. Pamat aj profil su umele z test_defensive.
"""

import json
import struct

import pytest

from guestparse.tests.test_defensive import INIT_VA, O_COMM, O_PID, O_TASKS, TASK_VA, _pa, _view

POB = 0xFFFF888000000000


def _layer(nodes=None, consistent=True, pob=POB, attempts=1, stop=None):
    if nodes is None:
        nodes = [["0x%x" % va, i + 1, i + 1, "proces%d" % i, False] for i, va in enumerate(TASK_VA)]
    return {"schema": "vmicollect/tasks-walk/1", "consistent": consistent, "page_offset_base": "0x%x" % pob,
            "attempts": [{"duration_us": 900, "reads": len(nodes) + 1, "nodes": len(nodes), "stop": stop}] * attempts,
            "nodes": nodes if consistent else []}


def _closed():
    view, img = _view(INIT_VA + O_TASKS)
    view.page_offset_base = POB
    return view, img


def test_bez_vrstvy_vysledok_nema_kluc_layer():
    view, _ = _closed()
    res = view.processes()
    assert res["walk"] == "next" and "layer" not in res and res["count"] == 3


def test_konzistentna_vrstva_ma_prednost():
    view, _ = _closed()
    res = view.processes(layer=_layer())
    assert res["walk"] == "layer" and not res["truncated"] and res["count"] == 3
    assert [p["pid"] for p in res["processes"]] == [1, 2, 3]
    assert all(p["in_snapshot"] for p in res["processes"])
    assert res["layer"] == {"used": True, "attempts": 1, "mismatch": 0, "mismatched": [], "snapshot_walk": "next",
                            "snapshot_truncated": False, "snapshot_count": 3}
    assert res["snapshot"]["walk"] == "next"  # kontroly integrity dostanu snimku, nie vrstvu


def test_vrstva_uzavrie_zoznam_roztrhnuty_v_snimke():
    """Snimka: posledny uzol ukazuje spat na prvy (cyklus), vrstva je uzavreta."""
    view, _ = _view(TASK_VA[0] + O_TASKS)
    view.page_offset_base = POB
    assert view.processes()["truncated"]
    res = view.processes(layer=_layer(attempts=2))
    assert not res["truncated"] and res["walk"] == "layer" and res["count"] == 3
    assert res["layer"]["snapshot_truncated"] is True and res["layer"]["attempts"] == 2


def test_uzol_vrstvy_inak_v_snimke_je_nezhoda_ale_zapocita_sa():
    view, img = _closed()
    img.write(_pa(TASK_VA[1]) + O_PID, struct.pack("<i", 99))  # stranka v snimke je z ineho okamihu
    res = view.processes(layer=_layer())
    assert res["count"] == 3 and res["layer"]["mismatch"] == 1
    assert [p["in_snapshot"] for p in res["processes"]] == [True, False, True]
    assert res["layer"]["mismatched"] == [{"pid": 2, "comm": "proces1", "task_va": "0x%x" % TASK_VA[1]}]


def test_nekonzistentna_vrstva_necha_pravidla_snimky():
    view, _ = _view(TASK_VA[0] + O_TASKS)
    view.page_offset_base = POB
    res = view.processes(layer=_layer(consistent=False, attempts=3, stop="cyklus v zozname"))
    assert res["truncated"] and res["walk"] != "layer"
    assert res["layer"]["used"] is False and "cyklus v zozname" in res["layer"]["reason"]


def test_iny_page_offset_base_vrstvu_odmietne():
    view, _ = _closed()
    res = view.processes(layer=_layer(pob=POB + (1 << 30)))
    assert res["walk"] == "next" and res["layer"]["used"] is False and "page_offset_base" in res["layer"]["reason"]


def test_bez_page_offset_base_v_snimke_sa_vrstva_neda_overit():
    view, _ = _view(INIT_VA + O_TASKS)
    res = view.processes(layer=_layer())
    assert res["walk"] == "next" and res["layer"]["used"] is False


def test_zly_tvar_vrstvy_sa_nepouzije():
    view, _ = _closed()
    for layer in ({"schema": "ina"}, _layer(nodes=[["0x1", 1, 1, "x"]]), {**_layer(), "page_offset_base": "nie"},
                  {**_layer(), "nodes": []}):
        res = view.processes(layer=layer)
        assert res["walk"] == "next" and res["layer"]["used"] is False, layer


def _meta_comm(raw):
    """The collector's encoding of comm (vmicollect/src/meta.c json_comm): a byte above 0x7e as \\u00XX."""
    return json.loads('"' + "".join(chr(c) if 0x20 <= c <= 0x7e and c not in (0x22, 0x5c) else "\\u%04x" % c
                                    for c in raw) + '"')


@pytest.mark.parametrize("raw", [b"proc\xe9", "café".encode("utf8"), b"a\"b\\c"])
def test_non_ascii_comm_agrees_with_its_page(raw):
    """The finding of the twelfth G0 verification: a comm with bytes above 0x7e must agree with its task_struct page
    (compared as bytes), else its sockets and memory patterns would drop out of the row."""
    view, img = _closed()
    img.write(_pa(TASK_VA[1]) + O_COMM, raw + b"\0" * (16 - len(raw)))
    nodes = [["0x%x" % va, i + 1, i + 1, "proces%d" % i, False] for i, va in enumerate(TASK_VA)]
    nodes[1][3] = _meta_comm(raw)
    res = view.processes(layer=_layer(nodes=nodes))
    assert [p["in_snapshot"] for p in res["processes"]] == [True, True, True] and res["layer"]["mismatch"] == 0
    assert res["processes"][1]["comm"] == view.cstr(_pa(TASK_VA[1]) + O_COMM, 16)


def test_a_different_comm_is_still_a_mismatch():
    view, img = _closed()
    img.write(_pa(TASK_VA[1]) + O_COMM, b"other\0")
    res = view.processes(layer=_layer())
    assert [p["in_snapshot"] for p in res["processes"]] == [True, False, True]
