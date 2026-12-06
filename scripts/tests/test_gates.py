"""scripts/gates.py: a stage counts only with a complete, verified record for this protocol and code."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

import pytest

from scripts import gates

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
# A small schema-3-like protocol: values of later stages are null or preliminary, determined_at says which.
STAGED = {
    "schema": "hyptcn3/collection-protocol/3", "name": "p", "note": "úsudok autora",
    "invalid_rows": {"max": 3, "traversals": ["processes"]}, "min_score_coverage": 557 / 720,
    "scenarios": {"low": {"intensity": "low", "rate": None}, "high": {"intensity": "high", "rate": None}},
    "analysis": {"k1": {"m": None, "rule": "95th percentile"}, "methods": {"Z1": {"grid": None}, "M": {"grid": None}}},
    "replacement": {"max_per_campaign": None, "same": ["vm"]},
    "determined_at": {"G1": ["analysis.k1.m"], "G2": ["invalid_rows.max", "min_score_coverage", "scenarios.*.rate"],
                      "G3a": ["analysis.methods.*.grid"], "G3b": ["replacement.max_per_campaign"]},
}


def text(doc, **dumps):
    return json.dumps(doc, ensure_ascii=False, **(dumps or {"indent": 1})) + "\n"


def changed(doc, values):
    """`doc` written with the value at each dotted path of `values` replaced."""
    doc = json.loads(json.dumps(doc))
    for path, value in values.items():
        *parents, key = path.split(".")
        node = doc
        for name in parents:
            node = node[name]
        node[key] = value
    return text(doc)


@pytest.fixture
def world(tmp_path, monkeypatch):
    protocol = tmp_path / "protocol.json"
    protocol.write_text('{"name": "p"}\n')
    results = tmp_path / "results"
    results.mkdir()
    # Since package B5b a record of a schema-3 protocol runs its self-check first (selfcheck_problems). The tests of
    # the stage chain and of the hash binding record small schema-3-like documents, which no self-check admits, so
    # it is stubbed here; the tests of the self-check before a record put the real one back (state["selfcheck"]).
    state = {"measurement": "m1", "selfcheck": getattr(gates, "selfcheck_problems", None)}
    monkeypatch.setattr(gates, "measurement_sha256", lambda: state["measurement"])
    monkeypatch.setattr(gates, "commit", lambda: "c" * 40)
    monkeypatch.setattr(gates, "selfcheck_problems", lambda protocol, stage: [], raising=False)
    return protocol, results, state


def passed(stage, **change):
    criteria = {name: {"passed": True, "evidence": "data/results/x.json"} for name in gates.CRITERIA[stage]}
    criteria.update(change)
    return criteria


def verified(stage, **change):
    verdicts = {name: "confirmed" for name in gates.CRITERIA[stage]}
    verdicts.update(change)
    return {"independent": True, "by": "second reader", "verdicts": verdicts}


def campaign(world, name, mode="campaign", roots=True, protocol_bytes=None):
    """A campaign directory as scripts/campaign.py init leaves it, as far as CAMPAIGN_RULE reads it (package B26):
    campaign.json (id, mode, the archive roots), plan.json and protocol.json, the protocol's bytes unless given."""
    protocol, results, _ = world
    directory = results.parent / "campaigns" / name
    directory.mkdir(parents=True)
    manifest = {"id": name, "mode": mode,
                **({"archive_roots": [{"name": "usb", "root": "/archiv"}, {"name": "hdd", "root": "/hdd"}]}
                   if roots else {})}
    (directory / "campaign.json").write_text(text(manifest))
    (directory / "plan.json").write_text(text({"sessions": []}))
    (directory / "protocol.json").write_bytes(protocol.read_bytes() if protocol_bytes is None else protocol_bytes)
    return directory


def write(world, stage, minutes=0, criteria=None, verification=None):
    protocol, results, _ = world
    frozen = campaign(world, f"kampan-{minutes}") if stage in gates.CAMPAIGN_STAGES else None  # CAMPAIGN_RULE
    return gates.write_record(results, protocol, stage, criteria or passed(stage), verification or verified(stage),
                              "command", now=T0 + timedelta(minutes=minutes), campaign=frozen)


def valid(world):
    protocol, results, _ = world
    return [row["stage"] for row in gates.status(results, protocol) if row["passed"]]


def test_stages_pass_in_order_and_only_with_their_predecessors(world):
    protocol, results, _ = world
    assert valid(world) == []
    with pytest.raises(ValueError, match="stage G0 is not valid: no record"):
        write(world, "G1")
    path, why = write(world, "G0")
    assert why == [] and json.loads(path.read_text())["values"]["passed"] is True
    write(world, "G1", 1)
    assert valid(world) == ["G0", "G1"]
    gates.require(results, protocol, "G2")
    with pytest.raises(ValueError, match="stage G2 is not valid"):
        gates.require(results, protocol, "G3a")


@pytest.mark.parametrize("criteria,verification,problem", [
    ({"tests": {"passed": False, "evidence": "log"}}, {}, "criterion not passed: tests"),
    ({"tests": {"passed": True, "evidence": " "}}, {}, "criterion without evidence: tests"),
    ({"tests": {"passed": "yes", "evidence": "log"}}, {}, "criterion not passed: tests"),
    ({}, {"tests": "refuted"}, "verification refuted: tests"),
    ({}, {"tests": "unverifiable"}, "verification unverifiable: tests"),
])
def test_a_failed_unproven_or_refuted_criterion_keeps_the_stage_open(world, criteria, verification, problem):
    path, why = write(world, "G0", criteria=passed("G0", **criteria), verification=verified("G0", **verification))
    assert problem in why and json.loads(path.read_text())["values"]["passed"] is False
    assert valid(world) == []


def test_record_must_list_exactly_the_criteria_of_the_stage_and_be_verified_independently(world):
    short = passed("G0")
    del short["tests"]
    assert write(world, "G0", 0, criteria=short)[1] == ["criteria differ from the stage definition"]
    extra = dict(passed("G0"), invented={"passed": True, "evidence": "x"})
    assert write(world, "G0", 1, criteria=extra)[1] == ["criteria differ from the stage definition"]
    own = dict(verified("G0"), independent=False)
    assert write(world, "G0", 2, verification=own)[1] == ["no independent verification"]
    partial = verified("G0")
    del partial["verdicts"]["tests"]
    assert write(world, "G0", 3, verification=partial)[1] == ["verification does not cover every criterion"]
    assert valid(world) == []


def test_changed_measurement_code_or_protocol_reopens_every_stage(world):
    protocol, results, state = world
    write(world, "G0")
    write(world, "G1", 1)
    state["measurement"] = "m2"
    rows = gates.status(results, protocol)
    assert rows[0]["problems"] == ["measurement code changed since the record"] and not rows[1]["passed"]
    state["measurement"] = "m1"
    protocol.write_text('{"name": "other"}\n')
    assert gates.status(results, protocol)[0]["problems"] == ["protocol file changed since the record"]


@pytest.mark.parametrize("before,after,valid_after", [
    # G2 determines its values (a '*' path among them): G0 and G1 stay valid
    (text(STAGED), changed(STAGED, {"scenarios.low.rate": 120.5, "scenarios.high.rate": 410.0, "invalid_rows.max": 4,
                                    "min_score_coverage": 524 / 720}), ["G0", "G1"]),
    # a changed G1 value reopens G1 and every later stage, not G0
    (text(STAGED), changed(STAGED, {"analysis.k1.m": 0.04}), ["G0"]),
    # G3b determines its value: G0 to G2 stay valid (G3a and G3b are dropped and hold no record, DROPPED_RULE)
    (text(STAGED), changed(STAGED, {"replacement.max_per_campaign": 2}), ["G0", "G1", "G2"]),
    # a value outside determined_at reopens every stage, also beside a path of a later stage
    (text(STAGED), changed(STAGED, {"invalid_rows.traversals": []}), []),
    # moving a path to another stage changes determined_at itself
    (text(STAGED), changed(STAGED, {"determined_at.G1": [], "determined_at.G2": [
        "invalid_rows.max", "min_score_coverage", "scenarios.*.rate", "analysis.k1.m"]}), []),
    # the same document in other bytes: only G4 and later hash the file
    (text(STAGED), text(STAGED, indent=None), ["G0", "G1", "G2"]),
    # without determined_at (schemas 1 and 2) every stage hashes the file, as before stage hashes
    (text({"name": "p"}), text({"name": "p"}, indent=None), []),
], ids=["G2_determined", "G1_changed", "G3b_determined", "outside", "determined_at_moved", "bytes_only",
        "no_determined_at"])
def test_a_stage_binds_the_protocol_without_the_values_of_later_stages(world, before, after, valid_after):
    protocol, results, _ = world
    protocol.write_text(before)
    recorded = [stage for stage in gates.STAGES if stage not in gates.DROPPED]  # DROPPED_RULE: no record of those.
    for minutes, stage in enumerate(recorded):
        assert write(world, stage, minutes)[1] == []
    assert valid(world) == recorded
    protocol.write_text(after)
    reopened = [row["stage"] for row in gates.status(results, protocol)
                if row["problems"] == ["protocol file changed since the record"]]
    assert valid(world) == valid_after and reopened == [s for s in recorded if s not in valid_after]


def test_a_record_carries_its_stage_hash_and_names_the_rule(world):
    protocol, _, _ = world
    protocol.write_text(text(STAGED))
    values = json.loads(write(world, "G0")[0].read_text())["values"]
    view = {"schema": "hyptcn3/collection-protocol/3", "name": "p", "note": "úsudok autora",
            "invalid_rows": {"traversals": ["processes"]},
            "scenarios": {"low": {"intensity": "low"}, "high": {"intensity": "high"}},
            "analysis": {"k1": {"rule": "95th percentile"}, "methods": {"Z1": {}, "M": {}}},
            "replacement": {"same": ["vm"]}, "determined_at": STAGED["determined_at"]}
    canonical = json.dumps(view, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert values["protocol_sha256"] == hashlib.sha256(canonical).hexdigest() == gates.stage_sha256(protocol, "G0")
    assert values["protocol_hash_rule"] == (
        "sha256 of the UTF-8 of json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False) of the "
        "protocol without the paths that determined_at assigns to stages after G0")
    assert gates.stage_binding(protocol, "G4") == (gates.sha256(protocol), "sha256 of the file bytes")


@pytest.mark.parametrize("determined_at,error", [
    ({"G2": ["invalid_rows.max"], "G7": ["name"]}, "determined_at must map stage names to lists of dotted paths"),
    ({"G2": ["determined_at.G1"]}, "determined_at path must start with a protocol key other than determined_at: "
                                   "determined_at.G1"),
    ({"G1": ["analysis.k1.m"], "G2": ["analysis.k1"]},
     "determined_at path analysis.k1 (G2) would delete analysis.k1.m (G1)"),
], ids=["unknown_stage", "itself", "deletes_earlier"])
def test_a_determined_at_that_could_unbind_a_value_of_its_own_stage_is_refused(world, determined_at, error):
    protocol, results, _ = world
    protocol.write_text(text(dict(STAGED, determined_at=determined_at)))
    with pytest.raises(ValueError) as refused:
        write(world, "G0")
    assert str(refused.value) == error and list(results.iterdir()) == []


def test_the_newest_record_decides_and_records_are_never_overwritten(world):
    write(world, "G0")
    write(world, "G0", 5, criteria=passed("G0", tests={"passed": False, "evidence": "log"}))
    assert valid(world) == []
    write(world, "G0", 9)
    assert valid(world) == ["G0"]
    with pytest.raises(FileExistsError):
        write(world, "G0", 9)


def test_cli_reports_status_and_refuses_a_stage_without_its_predecessor(world, capsys):
    protocol, results, _ = world
    assert gates.main(["status", "--protocol", str(protocol), "--results", str(results)]) == 2
    assert json.loads(capsys.readouterr().out)[0]["problems"] == ["no record"]
    assert gates.main(["require", "G1", "--protocol", str(protocol), "--results", str(results)]) == 2
    assert "stage G0 is not valid" in capsys.readouterr().err
    write(world, "G0")
    assert gates.main(["require", "G1", "--protocol", str(protocol), "--results", str(results)]) == 0


def test_gate_records_carry_the_header_the_claims_check_requires(world):
    record = json.loads(write(world, "G0")[0].read_text())
    assert {"schema", "date", "commit", "host", "guest", "command", "n", "values"} <= set(record)
    assert record["values"]["harness_sha256"] == gates.sha256(gates.__file__)


# Package B5b: `gates.py record Gk` runs the self-check of a schema-3 protocol for Gk first and writes nothing unless
# every check passed (lead's remarks on B4, part 1, section 2); CRITERIA stay as they are.

V5 = gates.ROOT / "config/collection-v5.json"


def v5_copy(protocol):
    """config/collection-v5.json written to the world's protocol file, the bounds m of G1 null (as until G1, stated)."""
    doc = json.loads(V5.read_text())
    for name in ("k1", "k2a", "k2b"):
        doc["analysis"][name]["m"] = None
    protocol.write_text(text(doc))
    return doc


def test_a_record_of_a_schema_3_protocol_writes_nothing_unless_its_self_check_passes_for_the_stage(world,
                                                                                                  monkeypatch):
    from scripts import protocol_v5
    protocol, results, state = world
    monkeypatch.setattr(gates, "selfcheck_problems", state["selfcheck"])
    doc = v5_copy(protocol)
    known = {"event type": set(doc["events"]["types"]), "profile": {s["profile"] for s in doc["scenarios"].values()},
             "control kind": set(doc["controls"]["kinds"])}
    # One event type unknown to lab/: the check lab_register fails, and no record is written.
    monkeypatch.setattr(protocol_v5, "lab_names", lambda: dict(known, **{"event type": known["event type"] - {
        "naprazdno"}}))
    with pytest.raises(ValueError) as refused:
        write(world, "G0")
    assert str(refused.value) == ("protocol self-check for stage G0 did not pass, nothing recorded: lab_register "
                                  "failed: unknown to lab/: naprazdno")
    assert list(results.iterdir()) == []
    # Every name known: G0 passes and is recorded; G1 is refused while its bounds m are null.
    monkeypatch.setattr(protocol_v5, "lab_names", lambda: known)
    path, why = write(world, "G0")
    assert why == [] and json.loads(path.read_text())["values"]["criteria"] == passed("G0")
    with pytest.raises(ValueError) as refused:
        write(world, "G1", 1)
    assert str(refused.value) == ("protocol self-check for stage G1 did not pass, nothing recorded: analysis failed: "
                                  + "; ".join(f"null at analysis.{name}.m determined at G1 (stage G1)"
                                              for name in ("k1", "k2a", "k2b")))
    assert list(results.iterdir()) == [path]


def test_a_check_pending_in_the_lab_also_writes_nothing(world, monkeypatch):
    """F8 of the B5b verification (package B10, mutant M45): a check that did not pass is not only a failed one. A
    name a later package registers in lab/ (protocol_v5.PENDING_IN_LAB, empty since B8, so here a monkeypatch) leaves
    lab_register pending, and the record is refused with nothing written."""
    from scripts import protocol_v5
    protocol, results, state = world
    monkeypatch.setattr(gates, "selfcheck_problems", state["selfcheck"])
    doc = v5_copy(protocol)
    known = {"event type": set(doc["events"]["types"]) - {"naprazdno"},
             "profile": {s["profile"] for s in doc["scenarios"].values()},
             "control kind": set(doc["controls"]["kinds"])}
    monkeypatch.setattr(protocol_v5, "lab_names", lambda: known)
    monkeypatch.setattr(protocol_v5, "PENDING_IN_LAB", ("naprazdno",))
    with pytest.raises(ValueError) as refused:
        write(world, "G0")
    assert str(refused.value) == ("protocol self-check for stage G0 did not pass, nothing recorded: lab_register "
                                  "pending: registered by a later package: naprazdno")
    assert list(results.iterdir()) == []


def test_the_self_check_before_a_record_reads_schema_3_only(world, tmp_path):
    """Schemas 1 and 2, and a file that is no JSON object, are recorded as before: no self-check applies."""
    protocol, _, state = world
    other = tmp_path / "other.json"
    for content in ('{"name": "p"}\n', '{"schema": "hyptcn3/collection-protocol/2", "name": "p"}\n', "not json\n",
                    "[1, 2]\n"):
        other.write_text(content)
        assert state["selfcheck"](other, "G0") == []


# Package B11 (agent G): the lead's answer to Q24 (2026-11-24), the numbers of the model of the early stop for the
# decision to start the campaign; no criterion. Package B26 (the lead's answer to Q118): in the record of G4, since G3b,
# which carried them, is dropped.

def test_a_g4_record_carries_the_numbers_of_the_early_stop_model_and_no_new_criterion(world, capsys):
    """Every record of stage G4 carries values.owner_information: features/audit_policy.py EARLY_STOP_MODEL (0.12 to
    0.28 false stops per healthy campaign, a model and not a measurement) with its source and note, and no other stage
    carries it. A G4 record whose criteria do not all pass is written with passed false and the stage stays open; the
    record with every criterion passed follows and passes. The criteria of G4 are those of the stage (no new
    criterion), and the command that writes the record prints the numbers beside its result."""
    from features.audit_policy import EARLY_STOP_MODEL
    protocol, results, _ = world
    for minutes, stage in enumerate(("G0", "G1", "G2")):
        assert write(world, stage, minutes)[1] == []
    first, why = write(world, "G4", 4, criteria=passed("G4", tag={"passed": False, "evidence": "open"}))
    record = json.loads(first.read_text())
    information = record["values"]["owner_information"]
    assert information["early_stop_model"] == EARLY_STOP_MODEL
    assert information["early_stop_model"]["false_stops_per_campaign"] == [0.12, 0.28]
    assert information["source"] == "features/audit_policy.py EARLY_STOP_MODEL" and "Q24" in information["note"]
    assert "no criterion" in information["note"] and "not a measurement" in EARLY_STOP_MODEL["kind"]
    assert why == record["values"]["problems"] == ["criterion not passed: tag"]
    assert record["values"]["passed"] is False and "G4" not in valid(world)
    final, why = write(world, "G4", 5)
    assert why == [] and valid(world) == ["G0", "G1", "G2", "G4"]
    assert json.loads(final.read_text())["values"]["owner_information"] == information
    for path in sorted(results.glob("gate_*.json")):
        values = json.loads(path.read_text())["values"]
        assert ("owner_information" in values) == (values["stage"] == "G4"), path.name
    assert gates.CRITERIA["G4"] == ("tag", "protocol_and_plan_hashed", "preregistration_pushed", "deviation_log_open")
    criteria, verification = results.parent / "criteria.json", results.parent / "verification.json"
    criteria.write_text(json.dumps(passed("G4", tag={"passed": False, "evidence": "open"})))
    verification.write_text(json.dumps(verified("G4")))
    capsys.readouterr()
    assert gates.main(["record", "G4", "--protocol", str(protocol), "--results", str(results), "--criteria",
                       str(criteria), "--verification", str(verification), "--command", "command", "--campaign",
                       str(campaign(world, "kampan-cli"))]) == 2
    printed = json.loads(capsys.readouterr().out)
    assert printed["owner_information"] == information and printed["problems"] == ["criterion not passed: tag"]
    assert printed["campaign"]["id"] == "kampan-cli"
    assert gates.main(["record", "G0", "--protocol", str(protocol), "--results", str(results), "--criteria",
                       str(criteria), "--verification", str(verification), "--command", "command"]) == 2
    assert "owner_information" not in json.loads(capsys.readouterr().out)


# Package B26 (the lead's answer to Q118 on POKYNY_SKRATENIE point 5): G3a and G3b are dropped (DROPPED_RULE).

def test_g3a_and_g3b_are_dropped_and_the_chain_passes_over_them(world, capsys):
    """status shows G3a and G3b as dropped (passed None, no record, no problem), so they neither pass nor open the
    chain: require passes over them, a stage after them needs the valid stages before it but those two (G4 needs G0,
    G1 and G2, G5 needs G4), and an open G2 still keeps G4 open; record refuses them by name and writes nothing; the
    command status exits 0 once every stage but the dropped ones has passed."""
    protocol, results, _ = world
    write(world, "G0", 0)
    write(world, "G1", 1)
    with pytest.raises(ValueError, match="stage G2 is not valid: no record"):
        gates.require(results, protocol, "G4")
    write(world, "G2", 2)
    rows = {row["stage"]: row for row in gates.status(results, protocol)}
    for stage in gates.DROPPED:
        assert rows[stage] == {"stage": stage, "passed": None, "record": None, "problems": [],
                               "dropped": gates.DROPPED_RULE}
        with pytest.raises(ValueError, match=f"stage {stage} is dropped and takes no record"):
            write(world, stage, 9)
    assert gates.DROPPED == ("G3a", "G3b") and "Q118" in gates.DROPPED_RULE
    assert not list(results.glob("gate_G3*.json"))
    assert rows["G4"]["problems"] == ["no record"]
    gates.require(results, protocol, "G4")
    with pytest.raises(ValueError, match="stage G4 is not valid: no record"):
        gates.require(results, protocol, "G5")
    write(world, "G4", 4)
    gates.require(results, protocol, "G5")
    status = ["status", "--protocol", str(protocol), "--results", str(results)]
    assert gates.main(status) == 2
    write(world, "G5", 5)
    write(world, "G6", 6)
    capsys.readouterr()
    assert gates.main(status) == 0
    printed = {row["stage"]: row for row in json.loads(capsys.readouterr().out)}
    assert [s for s, row in printed.items() if row["passed"]] == ["G0", "G1", "G2", "G4", "G5", "G6"]
    assert [s for s, row in printed.items() if "dropped" in row] == ["G3a", "G3b"]


# Package B26 (the lead's answers to Q121 and Q123): the record of G4 names the campaign it freezes (CAMPAIGN_RULE).

def unevaluated(evidence="the shortened G2 ran no session of it (POKYNY_SKRATENIE point 4, Q111, Q116)"):
    """An item of NOT_EVALUATED_RULE (the lead's answer to Q125): stated as not evaluated, never as passed."""
    return {"passed": None, "not_evaluated": gates.NOT_EVALUATED_RULE, "evidence": evidence}


def test_a_g2_record_states_three_criteria_as_not_evaluated_and_nothing_else(world):
    """NOT_EVALUATED_RULE (the lead's answer to Q125): a record of G2 passes with ground_truth_under_load,
    controls_paired and live_fault_injections stated as not evaluated and verified as not_evaluated; the same item for
    another criterion, the verdict confirmed for such an item, not_evaluated for a passed one, an item without its rule
    or its evidence, and the item at another stage keep the stage open."""
    write(world, "G0")
    write(world, "G1", 1)
    names = gates.NOT_EVALUATED["G2"]
    assert names == ("ground_truth_under_load", "controls_paired", "live_fault_injections")
    items, verdicts = {name: unevaluated() for name in names}, dict.fromkeys(names, "not_evaluated")
    path, why = write(world, "G2", 2, criteria=passed("G2", **items), verification=verified("G2", **verdicts))
    assert why == [] and valid(world) == ["G0", "G1", "G2"]
    record = json.loads(path.read_text())["values"]
    assert all(record["criteria"][name]["passed"] is None for name in names)  # Never stated as passed.
    for minutes, (criteria, verification, problem) in enumerate([
            ({**items, "event_effects": unevaluated()}, {**verdicts, "event_effects": "not_evaluated"},
             "criterion not passed: event_effects"),
            (items, {**verdicts, "controls_paired": "confirmed"}, "verification confirmed: controls_paired"),
            ({**items, "controls_paired": {"passed": True, "evidence": "x"}}, verdicts,
             "verification not_evaluated: controls_paired"),
            ({**items, "controls_paired": {**unevaluated(), "not_evaluated": "another rule"}}, verdicts,
             "criterion not passed: controls_paired"),
            ({**items, "controls_paired": unevaluated(" ")}, verdicts, "criterion not passed: controls_paired"),
    ], start=3):
        path, why = write(world, "G2", minutes, criteria=passed("G2", **criteria),
                          verification=verified("G2", **verification))
        assert problem in why and json.loads(path.read_text())["values"]["passed"] is False
    path, why = write(world, "G1", 20, criteria=passed("G1", fault_injections=unevaluated()),
                      verification=verified("G1", fault_injections="not_evaluated"))
    assert "criterion not passed: fault_injections" in why


def record_g4(world, frozen, minutes=9, stage="G4"):
    protocol, results, _ = world
    return gates.write_record(results, protocol, stage, passed(stage), verified(stage), "command",
                              now=T0 + timedelta(minutes=minutes), campaign=frozen)


def test_a_g4_record_names_the_campaign_it_freezes_and_refuses_one_it_cannot(world):
    """record G4 reads values.campaign from --campaign (id, directory, the sha256 of campaign.json, plan.json and
    protocol.json, the archive roots), never typed by hand; it refuses by name and writes nothing: G4 without
    --campaign, --campaign beside another stage, a directory without the files init writes, a campaign of mode
    rehearsal, one without archive roots and one whose protocol.json differs in its bytes from the protocol."""
    protocol, results, _ = world
    for minutes, stage in enumerate(("G0", "G1", "G2")):
        assert write(world, stage, minutes)[1] == []
    good = campaign(world, "kampan")
    with pytest.raises(ValueError, match=r"^a record of stage G4 names the campaign it freezes: --campaign DIR "
                                         r"\(scripts/gates.py CAMPAIGN_RULE\)$"):
        record_g4(world, None)
    with pytest.raises(ValueError, match=r"^a record of stage G2 takes no --campaign "
                                         r"\(scripts/gates.py CAMPAIGN_RULE\)$"):
        record_g4(world, good, stage="G2")
    (results.parent / "prazdny").mkdir()
    for directory, reason in (
            (results.parent / "prazdny", "holds no campaign.json, no plan.json, no protocol.json"),
            (campaign(world, "generalka", mode="rehearsal"), "is a campaign of mode 'rehearsal', not of mode campaign"),
            (campaign(world, "bez-korenov", roots=False), "froze no archive roots"),
            (campaign(world, "iny", protocol_bytes=b'{"name": "q"}\n'), "froze another protocol: its protocol.json "
                                                                       "differs in its bytes")):
        with pytest.raises(ValueError, match=re.escape(reason)):
            record_g4(world, directory)
    assert len(list(results.glob("gate_*.json"))) == 3  # G0, G1 and G2: no refusal wrote a record.
    path, why = record_g4(world, good)
    manifest = json.loads((good / "campaign.json").read_text())
    assert why == [] and json.loads(path.read_text())["values"]["campaign"] == {
        "id": "kampan", "directory": str(good), "campaign_sha256": gates.sha256(good / "campaign.json"),
        "plan_sha256": gates.sha256(good / "plan.json"), "protocol_sha256": gates.sha256(protocol),
        "archive_roots": manifest["archive_roots"], "rule": gates.CAMPAIGN_RULE}
    assert all(answer in gates.CAMPAIGN_RULE for answer in ("Q121", "Q123")) and gates.CAMPAIGN_STAGES == ("G4",)


def continuation(world, name, previous):
    """A campaign directory that continues `previous` (campaign.json continues, as scripts/campaign.py take_over)."""
    directory = campaign(world, name)
    manifest = json.loads((directory / "campaign.json").read_text())
    manifest["continues"] = {"campaign": previous.name, "directory": str(previous),
                             "campaign_sha256": gates.sha256(previous / "campaign.json")}
    (directory / "campaign.json").write_text(text(manifest))
    return directory


def test_require_campaign_admits_the_campaign_g4_names_and_its_continuations_only(world):
    """require_campaign, which scripts/campaign.py launch and run ask in mode campaign: the valid record of G4 names
    the campaign by the sha256 of its campaign.json, and a continuation passes when its chain of continues leads to
    it, every link checked by the sha256 its successor froze; any other campaign, its continuation, a link whose
    campaign.json changed, a changed campaign.json and a G4 that is not valid are refused by name."""
    protocol, results, state = world
    for minutes, stage in enumerate(("G0", "G1", "G2")):
        write(world, stage, minutes)
    frozen = campaign(world, "kampan")
    with pytest.raises(ValueError, match="^stage G4 is not valid: no record$"):
        gates.require_campaign(results, protocol, frozen)
    path, _ = record_g4(world, frozen, minutes=4)
    second = continuation(world, "kampan-2", frozen)
    third = continuation(world, "kampan-3", second)
    for directory in (frozen, second, third):
        gates.require_campaign(results, protocol, directory)
    other = campaign(world, "ina")
    sha = {d.name: gates.sha256(d / "campaign.json")[:12] for d in (frozen, other)}
    with pytest.raises(ValueError, match=re.escape(
            f"campaign ina (campaign.json {sha['ina']}) is not the campaign kampan ({sha['kampan']}) that the record "
            f"of G4 {path.name} names, nor a continuation of it (scripts/gates.py CAMPAIGN_RULE)")):
        gates.require_campaign(results, protocol, other)
    with pytest.raises(ValueError, match=re.escape("nor a continuation of it (its chain: ina-2 -> ina)")):
        gates.require_campaign(results, protocol, continuation(world, "ina-2", other))
    (second / "campaign.json").write_text((second / "campaign.json").read_text() + "\n")
    moved = f"^campaign kampan-3 continues kampan-2, which is not at {re.escape(str(second))} as it froze it"
    with pytest.raises(ValueError, match=moved):
        gates.require_campaign(results, protocol, third)
    (frozen / "campaign.json").write_text((frozen / "campaign.json").read_text() + "\n")
    with pytest.raises(ValueError, match=r"^campaign kampan \(campaign.json [0-9a-f]{12}\) is not the campaign "
                                         r"kampan "):
        gates.require_campaign(results, protocol, frozen)
    state["measurement"] = "m2"
    with pytest.raises(ValueError, match="^stage G4 is not valid: measurement code changed since the record$"):
        gates.require_campaign(results, protocol, frozen)


# ---------------------------------------------------------- the addendum (package B22, the lead's answer to Q109)

OLD, NEW, OTHER = "o" * 40, "n" * 40, "x" * 40  # Commits of the record's code m1, the current code m2 and a third.


def match(generator="nulovy", seed=0, equal=True, cesta="skratena", chyby=False, old=OLD, new=NEW):
    """A summary of tcn.suchy_beh zhoda-kodu (tcn/suchy_beh.py SCHEMA_ZHODA_KODU) of one pair of runs."""
    codes = {OLD: "m1", NEW: "m2", OTHER: "m3"}
    return {"schema": "hyptcn3/g1-code-match/1", "run": f"{generator}_{seed}", "generator": generator, "seed": seed,
            "cesta": cesta, "chyby": chyby, "equal": equal, "exit": 0 if equal else 1,
            "first_difference": None if equal else {"item": "k1 (I)", "detail": "x"},
            "runs": {"stary": {"dir": "a", "commit": old, "measurement_sha256": codes[old]},
                     "novy": {"dir": "b", "commit": new, "measurement_sha256": codes[new]}}}


@pytest.fixture
def carried(world, monkeypatch):
    """G0 and G1 recorded on the code m1, the code changed to m2 and G0 recorded again on it: G1's one problem is its
    measurement code. zhoda-kodu answers the pairs of `matches` (by the old run's --out) without reading runs."""
    from tcn import suchy_beh
    protocol, results, state = world
    write(world, "G0")
    g1, _ = write(world, "G1", 1)
    state["measurement"] = "m2"
    write(world, "G0", 2)
    matches = {"null": match(), "structured": match("strukturovany", 1)}
    monkeypatch.setattr(gates, "measurement_sha256_at", lambda commit: {OLD: "m1", NEW: "m2", OTHER: "m3"}[commit])
    monkeypatch.setattr(suchy_beh, "zhoda_kodu", lambda old, new, command=None: (
        matches[old.name]["exit"], matches[old.name]))
    pairs = [("runs/null", "new/null"), ("runs/structured", "new/structured")]
    return g1, matches, pairs


def test_an_addendum_carries_a_g1_record_over_to_new_measurement_code_with_a_proof_of_match(world, carried):
    """ADDENDUM_RULE (the lead's answer to Q109): a record of G1 whose one problem is its measurement code holds on the
    current code when its addendum, written by gates.py from equal matches of zhoda-kodu of seed 0 of the null generator
    and of a structured run (old run on the record's code, new run on the current one), names it; status says so."""
    protocol, results, _ = world
    g1, _, pairs = carried
    rows = gates.status(results, protocol)
    assert rows[1]["problems"] == [gates.MEASUREMENT_PROBLEM] and "addendum" not in rows[1]
    path = gates.write_addendum(results, protocol, "G1", g1, pairs, "the runs", now=T0 + timedelta(minutes=3))
    assert path.name == "addendum_G1_20260101T000300Z.json" and gates.newest(results, "G1")[0] == g1
    doc = json.loads(path.read_text())
    assert (doc["schema"], doc["values"]["from"], doc["values"]["to"]) == (gates.ADDENDUM_SCHEMA, "m1", "m2")
    assert doc["values"]["record"] == {"path": g1.name, "sha256": gates.sha256(g1), "measurement_sha256": "m1"}
    assert {"date", "commit", "host", "guest", "command", "n", "values", "note"} <= set(doc)
    rows = gates.status(results, protocol)
    assert (rows[1]["passed"], rows[1]["record"], rows[1]["addendum"]) == (True, str(g1), str(path))
    gates.require(results, protocol, "G2")


@pytest.mark.parametrize("change,error", [
    ({"stage": "G0"}, "stage G0 takes no addendum"),
    ({"null": match(equal=False)}, "run nulovy_0: no equal match of zhoda-kodu"),
    ({"null": match(cesta="plna")}, "run nulovy_0: not by the shortened path without --chyby"),
    ({"null": match(chyby=True)}, "run nulovy_0: not by the shortened path without --chyby"),
    ({"null": match(seed=1)}, "no match of seed 0 of the null generator"),
    ({"structured": match("nulovy", 0)}, "no match of a structured run"),
    ({"null": match(old=OTHER)}, "its stary run's commit " + OTHER + " is not of the measurement code m1"),
    ({"structured": match("strukturovany", 1, new=OLD)}, "its novy run's commit " + OLD + " is not of the measurement"),
])
def test_an_addendum_without_its_proof_is_refused_and_nothing_is_written(world, carried, change, error):
    """ADDENDUM_RULE: another stage, a match that is not equal, a run by the full path or with --chyby, no match of
    seed 0 of the null generator or of a structured run, and a run on a commit of another code are refused by name."""
    protocol, results, _ = world
    g1, matches, pairs = carried
    stage = change.pop("stage", "G1")
    matches.update(change)
    with pytest.raises(ValueError, match=re.escape(error)):
        gates.write_addendum(results, protocol, stage, g1, pairs, "the runs")
    assert not list(results.glob("addendum_*")) and not gates.status(results, protocol)[1]["passed"]


def test_an_addendum_carries_over_only_a_record_whose_one_problem_is_its_code(world, carried):
    """ADDENDUM_RULE: the record of a changed protocol is not carried over, nothing is written; and an addendum written
    ends when the record or the code changes again (status reads it again every time)."""
    protocol, results, state = world
    g1, _, pairs = carried
    path = gates.write_addendum(results, protocol, "G1", g1, pairs, "the runs", now=T0 + timedelta(minutes=3))
    state["measurement"] = "m3"
    assert gates.status(results, protocol)[1]["problems"] == [gates.MEASUREMENT_PROBLEM]
    state["measurement"] = "m2"
    assert gates.status(results, protocol)[1]["addendum"] == str(path)
    g1.write_text(g1.read_text().replace('"command"', '"command" ', 1))
    assert gates.status(results, protocol)[1]["problems"] == [gates.MEASUREMENT_PROBLEM]
    protocol.write_text('{"name": "other"}\n')
    with pytest.raises(ValueError, match="stage G0 is not valid: protocol file changed since the record"):
        gates.write_addendum(results, protocol, "G1", g1, pairs, "the runs", now=T0 + timedelta(minutes=4))
    assert list(results.glob("addendum_*")) == [path]


def test_the_cli_writes_an_addendum(world, carried, capsys):
    protocol, results, _ = world
    g1, _, pairs = carried
    argv = ["addendum", "G1", "--protocol", str(protocol), "--results", str(results), "--record", str(g1),
            *[x for pair in pairs for x in ("--pair", *pair)], "--command", "the runs"]
    assert gates.main(argv) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["record"] == str(g1) and gates.status(results, protocol)[1]["addendum"] == printed["addendum"]
    assert gates.main(["addendum", "G2", "--protocol", str(protocol), "--results", str(results), "--record", str(g1),
                       "--pair", "a", "b", "--command", "x"]) == 2
    assert "stage G2 takes no addendum (ADDENDUM_RULE)" in capsys.readouterr().err


@pytest.mark.parametrize("criteria,verification,problem", [
    ({"null_generator": {"passed": False, "evidence": "log"}}, {}, "criterion not passed: null_generator"),
    ({}, {"null_generator": "refuted"}, "verification refuted: null_generator"),
])
def test_an_addendum_carries_over_no_record_with_another_problem(world, monkeypatch, criteria, verification, problem):
    """ADDENDUM_RULE: an addendum that carries a record of G1 over when its one problem is its measurement code carries
    nothing when the record also has a criterion not passed or a verification not confirmed (status reads addenda only
    for the problems exactly [MEASUREMENT_PROBLEM]); status names both problems. The addendum is written by hand here,
    since gates.py addendum refuses such a record (finding 1 of the eighth verification of G0)."""
    protocol, results, state = world
    write(world, "G0")
    g1, why = write(world, "G1", 1, passed("G1", **criteria), verified("G1", **verification))
    assert why == [problem]
    state["measurement"] = "m2"
    write(world, "G0", 2)
    monkeypatch.setattr(gates, "measurement_sha256_at", lambda commit: {OLD: "m1", NEW: "m2"}[commit])
    addendum = {"schema": gates.ADDENDUM_SCHEMA, "values": {
        "stage": "G1", "record": {"path": g1.name, "sha256": gates.sha256(g1), "measurement_sha256": "m1"},
        "from": "m1", "to": "m2", "matches": [match(), match("strukturovany", 1)]}}
    assert gates.addendum_problems(addendum, "G1", g1, json.loads(g1.read_text()), "m2") == []
    (results / "addendum_G1_20260101T000300Z.json").write_text(text(addendum))
    row = gates.status(results, protocol)[1]
    assert (row["passed"], row["problems"]) == (False, [gates.MEASUREMENT_PROBLEM, problem]) and "addendum" not in row


@pytest.mark.parametrize("content", ["[]\n", "null\n", '"addendum"\n', "{not json\n"])
def test_a_file_of_an_addendum_that_is_no_json_object_carries_nothing_and_stops_nothing(world, carried, content):
    """carried_over passes over a file of an addendum that is not JSON or not a JSON object, as over any other file
    that is no addendum: the valid addendum beside it still carries the record over and status never stops on it
    (finding 5 of the eighth verification of G0)."""
    protocol, results, _ = world
    g1, _, pairs = carried
    path = gates.write_addendum(results, protocol, "G1", g1, pairs, "the runs", now=T0 + timedelta(minutes=3))
    (results / "addendum_G1_20260101T000400Z.json").write_text(content)
    assert gates.status(results, protocol)[1]["addendum"] == str(path)


@pytest.mark.parametrize("content,error", [("[]\n", "not a JSON object"), ("{not json\n", "Expecting property name")])
def test_a_file_of_a_record_that_is_no_json_object_is_refused_by_its_name(world, capsys, content, error):
    """newest refuses a file of a stage's record that is not JSON or not a JSON object by its name, and never takes
    an older record in its place: status and require stop with a ValueError, the callers' refusal, and the command
    line says why (finding 5 of the eighth verification of G0)."""
    protocol, results, _ = world
    write(world, "G0")
    (results / "gate_G0_20260101T000100Z.json").write_text(content)
    message = "gate_G0_20260101T000100Z.json is no record of a stage: " + error
    with pytest.raises(ValueError, match=re.escape(message)):
        gates.status(results, protocol)
    with pytest.raises(ValueError, match=re.escape(message)):
        gates.require(results, protocol, "G1")
    assert gates.main(["status", "--protocol", str(protocol), "--results", str(results)]) == 2
    assert message in capsys.readouterr().err


def test_the_measurement_code_of_a_commit_is_that_of_its_clean_tree():
    """measurement_sha256_at reads the commit's git objects: at HEAD of a tree whose measurement code is clean it is
    measurement_sha256 of the tree, and an unknown commit is refused."""
    from scripts import collection
    if collection.measurement_dirty():
        pytest.skip("the measurement code of this tree is not that of its commit")
    assert gates.measurement_sha256_at("HEAD") == gates.measurement_sha256()
    with pytest.raises(ValueError, match="no commit"):
        gates.measurement_sha256_at("0" * 40)
