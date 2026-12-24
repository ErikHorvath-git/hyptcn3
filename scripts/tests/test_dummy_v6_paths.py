"""Protocol v6 dummy test: a protocol with "dataset": "none" is a valid schema-3 file whose diagnostic runs go under
data/collections/dummy-* only and whose self-test records live there too (scripts/collection.py is_dummy, dummy_base,
dummy_selftests; scripts/protocol_v5.py OPTIONAL)."""
import json
from pathlib import Path

from scripts import collection, protocol_v5

ROOT = Path(__file__).resolve().parents[2]


def dummy():
    return json.loads((ROOT / "config/dummy-v6.json").read_text())


def test_the_dummy_protocol_has_the_layout_of_schema_3():
    assert protocol_v5.layout_problems(dummy()) == []


def test_dataset_may_only_say_none():
    p = dummy() | {"dataset": "benign"}
    assert protocol_v5.layout_problems(p) == ['invalid dataset: only "none" (a dummy test) is allowed']
    assert protocol_v5.layout_problems(dummy() | {"v6": []}) == ["invalid v6: not an object"]


def test_the_v5_protocol_is_no_dummy_and_keeps_its_layout():
    v5 = json.loads((ROOT / "config/collection-v5.json").read_text())
    assert protocol_v5.layout_problems(v5) == [] and not collection.is_dummy(v5)
    assert collection.dummy_selftests(v5) is None


def test_only_a_directory_named_dummy_under_data_collections_is_a_dummy_base():
    assert collection.is_dummy(dummy())
    assert collection.dummy_base(collection.COLLECTIONS / "dummy-v6" / "v6a")
    assert not collection.dummy_base(collection.COLLECTIONS)
    assert not collection.dummy_base(collection.COLLECTIONS / "20261221T192103477870Z_server-normal-v5" / "a")
    assert not collection.dummy_base(collection.DIAGNOSTICS / "dummy-v6")
    assert not collection.dummy_base(ROOT / "data/results")
    assert collection.dummy_selftests(dummy()) == collection.COLLECTIONS / "dummy-v6" / "selftest"
