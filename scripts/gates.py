#!/usr/bin/env python3
"""Readiness stages of protocol v5: one record per stage, each stage needs the ones before it.

  python3 scripts/gates.py status  --protocol P
  python3 scripts/gates.py require G2 --protocol P     exit 2 unless G0 and G1 have valid records
  python3 scripts/gates.py record  G1 --protocol P --criteria C.json --verification V.json --command "..."
  python3 scripts/gates.py addendum G1 --protocol P --record R --pair OLD NEW --pair OLD NEW --command "..."

A stage has passed when its newest record
  - names this protocol file and the current measurement code by sha256 (a documentation
    commit does not invalidate a stage, a change of measurement code or protocol does);
    stages G0 to G3b hash the protocol without the values that its determined_at assigns to
    later stages, so determining such a value keeps them valid, and G4 to G6 hash the file's
    bytes (stage_binding),
  - lists exactly the criteria of the stage (CRITERIA below), each passed with evidence,
  - carries an independent verification in which every criterion is confirmed.
record runs the self-check of a schema-3 protocol for the stage first (scripts/protocol_v5.py selfcheck: no value
of a stage up to it is null, and every other check) and writes nothing unless every check passed; it is no
criterion, it enforces the rule of the file that each record binds by its hash (lead's remarks on B4, part 1,
section 2). Records of schemas 1 and 2 are written as before.
A record of stage G4 also carries values.owner_information: the numbers of the model of the early stop
(features/audit_policy.py EARLY_STOP_MODEL; the lead's answer to Q24, 2026-11-24), for the decision to start the
campaign and no criterion (OWNER_INFORMATION). Q24 put them into the record of G3b, which the owner decided on; with G3b
dropped (package B26, DROPPED_RULE) the start is decided on the record of G4, the lead's "štart kampane" (Q118), so
they go there. write_record writes a record whose criteria do not all pass (it is recorded with passed false and its
problems, and the stage stays open).
An addendum (package B22, the lead's answer to Q109) carries a record of G1 over to new measurement code only with a
proof of match (ADDENDUM_RULE): the command runs tcn/suchy_beh.py zhoda-kodu on the pairs of runs itself and writes
addendum_G1_<UTC>.json; status then reads the record as valid on the new code, and on no other.
G3a and G3b are dropped (package B26, DROPPED_RULE): status shows them as dropped, neither valid nor open, require
passes over them and record refuses them by name.
The shortened G2 does not evaluate three of its criteria (the lead's answer to Q125, NOT_EVALUATED_RULE): a record of
G2 states each as not evaluated with the verdict not_evaluated, never as passed, and problems admits that for those
three only.
A record of stage G4 names the campaign it freezes (package B26, the lead's answers to Q121 and Q123, CAMPAIGN_RULE):
record G4 takes --campaign DIR and reads values.campaign from that directory; require_campaign, which
scripts/campaign.py asks before a campaign of mode campaign starts, refuses a campaign the valid record of G4 does not
name and does not continue.
The tool keeps the chain honest. What a criterion means is written in
docs/NAVRH_PROTOKOL_V5.sk.md (chapter 10) and docs/HARNESS_V5.sk.md; the evidence is produced
by the commands named there, never typed in by hand.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import collection, protocol_v5  # noqa: E402

SCHEMA = "hyptcn3/gate-record/1"
STAGES = ("G0", "G1", "G2", "G3a", "G3b", "G4", "G5", "G6")
# Criteria per stage. A record must list exactly these keys; adding a criterion here
# invalidates older records of that stage on purpose.
CRITERIA = {
    "G0": ("tests", "protocol_selfcheck", "audit_selftest", "corpus_to_training", "analysis_plan_bound",
           "test_sealed", "audit_probes_reproduced"),
    "G1": ("chain_end_to_end", "null_generator", "structured_generator", "diagnostics_controls",
           "marginal_change", "unscored_spans", "fault_injections"),
    "G2": ("guest_matches_repository", "event_effects", "restart_loops_bounded", "marked_rows_per_event",
           "profiles_load", "traffic_realism", "ground_truth_under_load", "controls_paired",
           "live_fault_injections", "worst_case_timing", "live_archive_parity"),
    "G3a": ("campaign_shaped_run", "feature_qualification", "changes_logged"),
    "G3b": ("candidate_commit_untouched", "chain_end_to_end", "replacement_limit", "no_unexplained_periodicity",
            "audit_bounds_hold", "owner_decision"),
    "G4": ("tag", "protocol_and_plan_hashed", "preregistration_pushed", "deviation_log_open"),
    "G5": ("plan_complete", "stop_rules", "campaign_record"),
    "G6": ("single_final_run", "report", "claims_check"),
}
VERDICTS = ("confirmed", "refuted", "unverifiable", "not_evaluated")  # The last only by NOT_EVALUATED_RULE (Q125).
# What a record's protocol_sha256 is the hash of; the record names it as protocol_hash_rule.
BYTES_RULE = "sha256 of the file bytes"
STAGE_RULE = ("sha256 of the UTF-8 of json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False) of the "
              "protocol without the paths that determined_at assigns to stages after {stage}")
# The lead's answer to Q24 (2026-11-24): what a record of a stage carries for the owner beside its criteria, by stage;
# information only, never a criterion (problems does not read it).
OWNER_INFORMATION = {"G4": ("early_stop_model", "features/audit_policy.py EARLY_STOP_MODEL")}  # G3b's until B26.
OWNER_NOTE = ("the lead's answer to Q24 (2026-11-24): the numbers of the model of the early stop, a model and not a "
              "measurement, for the decision to start the campaign (the owner's on G3b until package B26, the lead's "
              "štart kampane on G4 since, Q118); information, no criterion")


def owner_information(stage):
    """values.owner_information of a record of `stage` (OWNER_INFORMATION), None for a stage that carries none."""
    if stage not in OWNER_INFORMATION:
        return None
    from features.audit_policy import EARLY_STOP_MODEL  # Inside the function: only a record of G4 reads it.
    key, source = OWNER_INFORMATION[stage]
    return {key: EARLY_STOP_MODEL, "source": source, "note": OWNER_NOTE}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical(doc):
    """The canonical JSON of a protocol document, as STAGE_RULE names it."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def later_paths(determined_at, stage):
    """The paths (lists of keys) that determined_at assigns to stages after `stage`.

    Refuses a determined_at under which a record could stop binding a value of its own or an
    earlier stage: one that does not map stage names to lists of dotted paths, a path that starts
    at determined_at itself or with '*', and a path that would delete a path of an earlier stage.
    """
    if type(determined_at) is not dict or any(
            name not in STAGES or type(paths) is not list
            or not all(type(path) is str and all(path.split(".")) for path in paths)
            for name, paths in determined_at.items()):
        raise ValueError("determined_at must map stage names to lists of dotted paths")
    found = [(STAGES.index(name), name, path, path.split("."))
             for name, paths in determined_at.items() for path in paths]
    for order, name, path, keys in found:
        if keys[0] in ("*", "determined_at"):
            raise ValueError("determined_at path must start with a protocol key other than determined_at: " + path)
        for earlier, earlier_name, other, other_keys in found:
            if earlier < order and len(keys) <= len(other_keys) and all(
                    a == b or "*" in (a, b) for a, b in zip(keys, other_keys)):
                raise ValueError(f"determined_at path {path} ({name}) would delete {other} ({earlier_name})")
    return [keys for order, _, _, keys in found if order > STAGES.index(stage)]


def delete_path(node, keys):
    """Delete from `node` the keys that the path `keys` names; '*' stands for every key of an object."""
    if type(node) is dict:
        for name in list(node) if keys[0] == "*" else [keys[0]] if keys[0] in node else []:
            if len(keys) > 1:
                delete_path(node[name], keys[1:])
            else:
                del node[name]


def stage_binding(protocol_path, stage):
    """(sha256, rule) with which a record of `stage` binds the protocol file.

    G0 to G3b hash the canonical JSON of the document without the paths that its determined_at
    assigns to a later stage (the keys deleted), so filling or changing a value of a later stage
    keeps them valid, while every other change, determined_at itself included, reopens them.
    G4 to G6 hash the file's bytes, as does every stage of a document without determined_at
    (schemas 1 and 2) and of a file that is not a JSON object.
    """
    if stage not in STAGES:
        raise ValueError("unknown stage: " + str(stage))
    data = Path(protocol_path).read_bytes()
    try:
        doc = json.loads(data)
    except ValueError:
        doc = None
    if type(doc) is not dict or "determined_at" not in doc or STAGES.index(stage) >= STAGES.index("G4"):
        return hashlib.sha256(data).hexdigest(), BYTES_RULE
    for keys in later_paths(doc["determined_at"], stage):
        delete_path(doc, keys)
    return hashlib.sha256(canonical(doc).encode()).hexdigest(), STAGE_RULE.format(stage=stage)


def stage_sha256(protocol_path, stage):
    """The protocol hash that a valid record of `stage` carries (stage_binding)."""
    return stage_binding(protocol_path, stage)[0]


def measurement_sha256():
    """One hash over the measurement sources that collection.py pins for pilots and campaigns."""
    return hashlib.sha256(json.dumps(collection.measurement_sources(), sort_keys=True).encode()).hexdigest()


_AT = {}  # measurement_sha256_at by the full sha of a commit: a commit's tree never changes.


def measurement_sha256_at(commit):
    """measurement_sha256 of the tree of `commit` (its git objects, not the working tree): the same sources
    (collection.is_measurement under collection.MEASUREMENT_DIRS) hashed the same way, so that the code of a run or a
    record on another commit can be named (ADDENDUM_RULE; tcn/suchy_beh.py ZHODA_KODU_RULE)."""
    git = ["git", "-C", str(ROOT)]
    full = subprocess.run([*git, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"], capture_output=True,
                          text=True).stdout.strip()
    if not full:
        raise ValueError(f"no commit {commit!r} in {ROOT}")
    if full not in _AT:
        names = subprocess.run([*git, "ls-tree", "-r", "-z", "--name-only", full, "--", *collection.MEASUREMENT_DIRS],
                               capture_output=True, check=True).stdout.decode().split("\0")
        sources = {}
        for name in sorted(n for n in names if n and collection.is_measurement(n)):
            blob = subprocess.run([*git, "cat-file", "blob", f"{full}:{name}"], capture_output=True, check=True).stdout
            sources[name] = hashlib.sha256(blob).hexdigest()
        _AT[full] = hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest()
    return _AT[full]


def commit():
    return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def problems(record, stage, protocol_sha, measurement):
    """Why this record does not prove the stage for the current protocol and code; [] when it does.

    protocol_sha is the current stage_sha256 of the protocol for this stage.
    """
    out = []
    v = record.get("values", {})
    if record.get("schema") != SCHEMA or v.get("stage") != stage:
        return ["not a record of stage " + stage]
    if v.get("protocol_sha256") != protocol_sha:
        out.append("protocol file changed since the record")
    if v.get("measurement_sha256") != measurement:
        out.append(MEASUREMENT_PROBLEM)
    criteria = v.get("criteria")
    if type(criteria) is not dict or set(criteria) != set(CRITERIA[stage]):
        return out + ["criteria differ from the stage definition"]
    for name in CRITERIA[stage]:
        item = criteria[name]
        if not_evaluated(stage, name, item):  # NOT_EVALUATED_RULE (Q125): stated as not evaluated, never passed.
            continue
        if type(item) is not dict or item.get("passed") is not True:
            out.append("criterion not passed: " + name)
        elif not isinstance(item.get("evidence"), str) or not item["evidence"].strip():
            out.append("criterion without evidence: " + name)
    check = v.get("verification")
    if type(check) is not dict or check.get("independent") is not True or not check.get("by"):
        return out + ["no independent verification"]
    verdicts = check.get("verdicts")
    if type(verdicts) is not dict or set(verdicts) != set(CRITERIA[stage]):
        return out + ["verification does not cover every criterion"]
    out += [f"verification {verdict}: {name}" for name, verdict in sorted(verdicts.items())
            if verdict != (NOT_EVALUATED_VERDICT if not_evaluated(stage, name, criteria[name]) else "confirmed")]
    return out


def newest(results, stage):
    """(path, record) of the newest record of `stage` in `results` by its date, else (None, None). A file of a record
    that is no JSON object is refused by name, never skipped, so that an older record never stands in for it."""
    found = []
    for path in sorted(Path(results).glob(f"gate_{stage}_*.json")):
        try:
            record = json.loads(path.read_text())
        except ValueError as error:
            raise ValueError(f"{path.name} is no record of a stage: {error}") from None
        if type(record) is not dict:
            raise ValueError(f"{path.name} is no record of a stage: not a JSON object")
        found.append((record.get("date", ""), path, record))
    return max(found, key=lambda item: item[0])[1:] if found else (None, None)


def status(results, protocol):
    measurement = measurement_sha256()
    rows, open_before = [], False
    for stage in STAGES:
        if stage in DROPPED:  # DROPPED_RULE: no record, and the chain goes on past it.
            rows.append({"stage": stage, "passed": None, "record": None, "problems": [], "dropped": DROPPED_RULE})
            continue
        path, record = newest(results, stage)
        why = ["no record"] if record is None else problems(record, stage, stage_sha256(protocol, stage), measurement)
        carried = carried_over(results, stage, path, record, measurement) if why == [MEASUREMENT_PROBLEM] else None
        if carried is not None:  # ADDENDUM_RULE: the record holds on this code by the proof of match.
            why = []
        if open_before and not why:
            why = ["an earlier stage is not valid"]
        rows.append({"stage": stage, "passed": not why, "record": str(path) if path else None, "problems": why,
                     **({"addendum": str(carried)} if carried is not None else {})})
        open_before = open_before or bool(why)
    return rows


# ---------------------------------------------------------- the dropped stages (package B26, the lead's answer to Q118)

DROPPED = ("G3a", "G3b")
DROPPED_RULE = (
    "the lead's skeleton of G4 and G5 (answer to Q118, 2026-12-05) on POKYNY_SKRATENIE point 5 (2026-12-03): stage G3 is "
    "cancelled, so G3a and G3b have no rehearsal and no record; every later stage stands on the valid records of the "
    "stages before it but those two (a campaign of mode campaign on G0, G1, G2 and G4), the first groups of the "
    "campaign are its inline G3b (scripts/campaign.py G3B_INLINE_RULE), and the values that determined_at assigns to "
    "G3a and G3b are written by python -m tcn.hodnoty before the record of G4, whose self-check holds them (Q120); "
    "status shows each as dropped, neither valid nor open, require passes over it and record refuses it by name")


# ---------------------------------------------------------- the criteria the shortened G2 does not evaluate (Q125)

NOT_EVALUATED = {"G2": ("ground_truth_under_load", "controls_paired", "live_fault_injections")}
NOT_EVALUATED_VERDICT = "not_evaluated"
NOT_EVALUATED_RULE = (
    "the lead's answer to Q125 (2026-12-06T11:35Z, option A) on POKYNY_SKRATENIE point 4 (2026-12-03: the shortened "
    "G2 gives only the values the audit of the campaign needs) and the answers to Q111 and Q116 (the rest of the list "
    "of G2 dropped): a record of G2 states ground_truth_under_load, controls_paired and live_fault_injections as not "
    "evaluated, an item {passed: null, not_evaluated: this rule, evidence: what stands in for it, or why nothing "
    "does}, never as passed; the independent verification of G2 gives such a criterion the verdict not_evaluated "
    "once it has checked that no session of it ran and the record does not claim it, never confirmed; problems admits "
    "such an item and verdict only for these criteria of G2, and every other criterion as before")


def not_evaluated(stage, name, item):
    """NOT_EVALUATED_RULE: whether the item states criterion `name` of `stage` as not evaluated, as the rule admits."""
    return (name in NOT_EVALUATED.get(stage, ()) and type(item) is dict and item.get("passed") is None
            and item.get("not_evaluated") == NOT_EVALUATED_RULE
            and isinstance(item.get("evidence"), str) and bool(item["evidence"].strip()))


# ---------------------------------------------------------- the campaign of G4 (package B26, answers to Q121 and Q123)

CAMPAIGN_STAGES = ("G4",)
CAMPAIGN_FILES = ("campaign.json", "plan.json", "protocol.json")  # What scripts/campaign.py init writes once.
CAMPAIGN_RULE = (
    "the lead's answer to Q121 (2026-12-05T14:45Z: the record of G4 names the paths, identities and reserves of the "
    "archive roots and the hash of campaign.json) and Q123 (scripts/campaign.py init of mode campaign stands on G0 to "
    "G2, so the campaign exists before the record of G4): a record of stage G4 names the campaign it freezes in "
    "values.campaign, which record G4 --campaign DIR reads from that campaign's directory, never typed by hand: its "
    "id and directory, the sha256 of campaign.json, plan.json and protocol.json, and the archive roots campaign.json "
    "froze; record refuses G4 without --campaign, --campaign beside another stage, a directory without those files, a "
    "campaign of another mode than campaign or without archive roots, and one whose protocol.json differs in its "
    "bytes from the protocol of the record; require_campaign, which scripts/campaign.py launch and run ask in mode "
    "campaign, refuses a campaign that is not the one the valid record of G4 names and does not continue it "
    "(campaign.json continues, every link of the chain checked by the sha256 its successor froze)")


def campaign_values(directory, protocol):
    """values.campaign of a record of stage G4 (CAMPAIGN_RULE), read from the campaign's directory; ValueError by name
    before anything is written."""
    directory = Path(directory).absolute()
    missing = [name for name in CAMPAIGN_FILES if not (directory / name).is_file()]
    if missing:
        raise ValueError(f"--campaign {directory} holds no " + ", no ".join(missing) + " (scripts/gates.py "
                         "CAMPAIGN_RULE)")
    manifest = json.loads((directory / "campaign.json").read_text())
    if manifest.get("mode") != "campaign":
        raise ValueError(f"--campaign {directory} is a campaign of mode {manifest.get('mode')!r}, not of mode campaign "
                         "(scripts/gates.py CAMPAIGN_RULE)")
    if not manifest.get("archive_roots"):
        raise ValueError(f"--campaign {directory} froze no archive roots (scripts/gates.py CAMPAIGN_RULE)")
    if sha256(directory / "protocol.json") != sha256(protocol):
        raise ValueError(f"--campaign {directory} froze another protocol: its protocol.json differs in its bytes from "
                         f"{protocol} (scripts/gates.py CAMPAIGN_RULE)")
    return {"id": manifest["id"], "directory": str(directory),
            "campaign_sha256": sha256(directory / "campaign.json"), "plan_sha256": sha256(directory / "plan.json"),
            "protocol_sha256": sha256(directory / "protocol.json"), "archive_roots": manifest["archive_roots"],
            "rule": CAMPAIGN_RULE}


def require_campaign(results, protocol, directory):
    """CAMPAIGN_RULE: raise unless the valid record of G4 for this protocol and code names the campaign at `directory`
    or a campaign it continues, through every link of its chain of continuations."""
    row = next(row for row in status(results, protocol) if row["stage"] == "G4")
    if not row["passed"]:
        raise ValueError("stage G4 is not valid: " + "; ".join(row["problems"]))
    record = Path(row["record"])
    named = json.loads(record.read_text())["values"].get("campaign") or {}
    if not named.get("campaign_sha256"):
        raise ValueError(f"the record of G4 {record.name} names no campaign (scripts/gates.py CAMPAIGN_RULE)")
    here, chain = Path(directory), []
    frozen = first = sha256(here / "campaign.json")
    while frozen != named["campaign_sha256"]:  # Each link is a sha256 its successor froze, so the chain has no cycle.
        manifest = json.loads((here / "campaign.json").read_text())
        chain.append(str(manifest.get("id")))
        link = manifest.get("continues")
        if not link:
            raise ValueError(f"campaign {chain[0]} (campaign.json {first[:12]}) is not the campaign {named.get('id')} "
                             f"({named['campaign_sha256'][:12]}) that the record of G4 {record.name} names, nor a "
                             "continuation of it" + (f" (its chain: {' -> '.join(chain)})" if len(chain) > 1 else "")
                             + " (scripts/gates.py CAMPAIGN_RULE)")
        here = Path(str(link.get("directory")))
        if not (here / "campaign.json").is_file() or sha256(here / "campaign.json") != link.get("campaign_sha256"):
            raise ValueError(f"campaign {chain[-1]} continues {link.get('campaign')}, which is not at {here} as it "
                             "froze it (campaign.json missing or with another sha256; scripts/gates.py CAMPAIGN_RULE)")
        frozen = link["campaign_sha256"]


# ---------------------------------------------------------- the addendum (package B22, the lead's answer to Q109)

MEASUREMENT_PROBLEM = "measurement code changed since the record"
ADDENDUM_SCHEMA = "hyptcn3/gate-addendum/1"
ADDENDUM_STAGES = ("G1",)  # The exception is one of tcn/suchy_beh.py FAMILY_RULE and CODE_RULE, the rules of G1's runs.
ADDENDUM_RUNS = {"nulovy": "seed 0 of the null generator", "strukturovany": "a structured run"}
ADDENDUM_RULE = (
    "the lead's answer to Q109 (2026-12-03T20:05Z): the exception from tcn/suchy_beh.py FAMILY_RULE and CODE_RULE only "
    "with a proof of match, so that the runs of G1 are not repeated after package B22 changes the measurement code; a "
    "record of stage G1 whose one problem is its measurement code holds on the current code when an addendum "
    "(addendum_G1_<UTC>.json in the results, written by gates.py addendum G1 and never by hand) names that record by "
    "its file name and sha256, its measurement hash as `from` and the current one as `to`, and holds the summaries of "
    "tcn.suchy_beh zhoda-kodu, which the command runs itself on the pairs of --out it is given (the old run, the same "
    "run on the new code), of seed 0 of the null generator and of a structured run, each by the shortened path without "
    "--chyby, each equal (exit 0), its old run on a commit of the code `from` and its new run on one of the code `to` "
    "(measurement_sha256_at, read again whenever the addendum is read); a change of the record, of the code or of any "
    "other problem of the record ends it (a changed protocol, a criterion not passed, a verification not confirmed "
    "stay), and no stage but G1 takes an addendum")


def _matches_problems(matches, old, new):
    """Why the summaries of zhoda-kodu in an addendum do not prove the match of ADDENDUM_RULE; [] when they do."""
    out, covered = [], set()
    for match in matches:
        match = match if type(match) is dict else {}
        name = match.get("run")
        if (match.get("schema"), match.get("equal"), match.get("exit")) != ("hyptcn3/g1-code-match/1", True, 0):
            out.append(f"run {name}: no equal match of zhoda-kodu")
            continue
        if match.get("cesta") != "skratena" or match.get("chyby") is not False:
            out.append(f"run {name}: not by the shortened path without --chyby")
            continue
        runs = match.get("runs") if type(match.get("runs")) is dict else {}
        wrong = []
        for key, code in (("stary", old), ("novy", new)):
            run = runs.get(key) if type(runs.get(key)) is dict else {}
            try:
                found = measurement_sha256_at(run.get("commit")) if type(run.get("commit")) is str else None
            except (ValueError, OSError, subprocess.CalledProcessError):
                found = None
            if found != code or run.get("measurement_sha256") != code:
                wrong.append(f"its {key} run's commit {run.get('commit')} is not of the measurement code {code}")
        if wrong:
            out += [f"run {name}: {text}" for text in wrong]
            continue
        if match.get("generator") == "nulovy" and match.get("seed") == 0:
            covered.add("nulovy")
        elif match.get("generator") == "strukturovany":
            covered.add("strukturovany")
    return out + [f"no match of {what}" for key, what in ADDENDUM_RUNS.items() if key not in covered]


def addendum_problems(addendum, stage, record_path, record, measurement):
    """Why `addendum` does not carry the record of `stage` at `record_path` over to the measurement code `measurement`
    (ADDENDUM_RULE); [] when it does."""
    v = addendum.get("values") if type(addendum) is dict and type(addendum.get("values")) is dict else {}
    if (type(addendum) is not dict or stage not in ADDENDUM_STAGES or addendum.get("schema") != ADDENDUM_SCHEMA
            or v.get("stage") != stage):
        return ["not an addendum of stage " + stage]
    named = v.get("record") if type(v.get("record")) is dict else {}
    old = (record.get("values") or {}).get("measurement_sha256")
    out = []
    if named.get("path") != Path(record_path).name or named.get("sha256") != sha256(record_path):
        out.append("it names another record")
    if v.get("from") != old or named.get("measurement_sha256") != old:
        out.append("it starts from another measurement code than the record's")
    if v.get("to") != measurement:
        out.append("it leads to another measurement code than the current one")
    return out + _matches_problems(v.get("matches") if type(v.get("matches")) is list else [], old, measurement)


def carried_over(results, stage, path, record, measurement):
    """The newest addendum in `results` that carries the record of `stage` at `path` over to `measurement`
    (ADDENDUM_RULE), else None."""
    if stage not in ADDENDUM_STAGES or record is None:
        return None
    for candidate in sorted(Path(results).glob(f"addendum_{stage}_*.json"), reverse=True):
        try:
            addendum = json.loads(candidate.read_text())
        except ValueError:
            continue
        if not addendum_problems(addendum, stage, path, record, measurement):
            return candidate
    return None


def write_addendum(results, protocol, stage, record_path, pairs, command, now=None):
    """Write an addendum (ADDENDUM_RULE) for the record of `stage` at `record_path`: tcn/suchy_beh.py zhoda_kodu runs
    on every pair (the --out of a run on the record's code, the --out of the same run on the current code). Refuses,
    writing nothing, another stage, a record of predecessors not valid now or with any problem but its measurement
    code, and an addendum that would not carry the record over (addendum_problems); never overwrites."""
    if stage not in ADDENDUM_STAGES:
        raise ValueError(f"stage {stage} takes no addendum (ADDENDUM_RULE)")
    require(results, protocol, stage)
    record_path = Path(record_path)
    record = json.loads(record_path.read_text())
    measurement = measurement_sha256()
    why = problems(record, stage, stage_sha256(protocol, stage), measurement)
    if why != [MEASUREMENT_PROBLEM]:
        raise ValueError(f"the record {record_path.name} has the problems {why}; an addendum carries over only a "
                         f"record whose one problem is '{MEASUREMENT_PROBLEM}' (ADDENDUM_RULE), nothing written")
    from tcn import suchy_beh
    matches = [suchy_beh.zhoda_kodu(Path(old), Path(new), command)[1] for old, new in pairs]
    now = now or datetime.now(timezone.utc)
    old = record["values"]["measurement_sha256"]
    addendum = {"schema": ADDENDUM_SCHEMA, "date": now.isoformat(timespec="seconds"), "commit": commit(),
                "host": socket.gethostname(), "guest": "pozri dokazy jednotlivych behov", "command": command,
                "n": len(matches),
                "values": {"stage": stage, "record": {"path": record_path.name, "sha256": sha256(record_path),
                                                      "measurement_sha256": old},
                           "from": old, "to": measurement, "matches": matches, "rule": ADDENDUM_RULE},
                "note": "Doplnok zaznamu stupna podla vynimky veduceho (Q109); nie je to meranie. Platnost pocita "
                        "scripts/gates.py status."}
    why = addendum_problems(addendum, stage, record_path, record, measurement)
    if why:
        raise ValueError("the addendum would not carry the record over, nothing written: " + "; ".join(why))
    path = Path(results) / f"addendum_{stage}_{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    with path.open("x") as stream:
        json.dump(addendum, stream, indent=1, ensure_ascii=False)
        stream.write("\n")
    return path


def require(results, protocol, stage):
    """Raise unless every stage before `stage` has a valid record for this protocol and code."""
    if stage not in STAGES:
        raise ValueError("unknown stage: " + str(stage))
    for row in status(results, protocol)[:STAGES.index(stage)]:
        if not row["passed"] and "dropped" not in row:  # DROPPED_RULE: a dropped stage is passed over.
            raise ValueError(f"stage {row['stage']} is not valid: " + "; ".join(row["problems"]))


def selfcheck_problems(protocol, stage):
    """Why the self-check of a schema-3 protocol file does not admit a record of `stage`: one line per check of
    protocol_v5.selfcheck(protocol, stage=stage) that did not pass, as "<check> <result>: <reasons>"; [] when every
    check passed, and for a file of schema 1 or 2 or one that is no JSON object (recorded as before)."""
    try:
        doc = json.loads(Path(protocol).read_bytes())
    except ValueError:
        return []
    if type(doc) is not dict or doc.get("schema") != protocol_v5.SCHEMA:
        return []
    report = protocol_v5.selfcheck(protocol, stage=stage)
    return [f"{c['check']} {c['result']}" + (": " + "; ".join(c["reasons"]) if c["reasons"] else "")
            for c in report["checks"] if c["result"] != "passed"]


def write_record(results, protocol, stage, criteria, verification, command, now=None, campaign=None):
    """Write a stage record. Refuses a dropped stage (DROPPED_RULE), a record of G4 without the campaign it freezes and
    a campaign beside another stage (CAMPAIGN_RULE), a stage whose predecessors are not valid, a schema-3 protocol
    whose self-check for the stage does not pass (selfcheck_problems), a campaign campaign_values refuses, and to
    overwrite; a refusal writes nothing."""
    if stage in DROPPED:
        raise ValueError(f"stage {stage} is dropped and takes no record (scripts/gates.py DROPPED_RULE)")
    if (campaign is None) == (stage in CAMPAIGN_STAGES):
        raise ValueError(f"a record of stage {stage} " + ("names the campaign it freezes: --campaign DIR"
                                                          if campaign is None else "takes no --campaign")
                         + " (scripts/gates.py CAMPAIGN_RULE)")
    require(results, protocol, stage)
    protocol_sha, rule = stage_binding(protocol, stage)
    refused = selfcheck_problems(protocol, stage)
    if refused:
        raise ValueError(f"protocol self-check for stage {stage} did not pass, nothing recorded: " + " | ".join(refused))
    frozen = None if campaign is None else campaign_values(campaign, protocol)
    now = now or datetime.now(timezone.utc)
    values = {"stage": stage, "protocol": str(protocol), "protocol_sha256": protocol_sha, "protocol_hash_rule": rule,
              "measurement_sha256": measurement_sha256(), "harness_sha256": sha256(__file__),
              "criteria": criteria, "verification": verification}
    if frozen is not None:
        values["campaign"] = frozen
    information = owner_information(stage)
    if information is not None:  # Q24: the numbers the owner sees when deciding (G3b); no criterion.
        values["owner_information"] = information
    record = {"schema": SCHEMA, "date": now.isoformat(timespec="seconds"), "commit": commit(),
              "host": socket.gethostname(), "guest": "pozri dokazy jednotlivych kriterii", "command": command,
              "n": len(CRITERIA[stage]), "values": values,
              "note": "Zaznam stupna pripravenosti protokolu v5; nie je to meranie. Platnost pocita scripts/gates.py status."}
    why = problems(record, stage, values["protocol_sha256"], values["measurement_sha256"])
    values["passed"] = not why
    values["problems"] = why
    path = Path(results) / f"gate_{stage}_{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    with path.open("x") as stream:
        json.dump(record, stream, indent=1, ensure_ascii=False)
        stream.write("\n")
    return path, why


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("status", "require", "record", "addendum"):
        p = sub.add_parser(name)
        if name != "status":
            p.add_argument("stage", choices=STAGES)
        p.add_argument("--protocol", type=Path, required=True)
        p.add_argument("--results", type=Path, default=ROOT / "data/results")
        if name == "record":
            p.add_argument("--criteria", type=Path, required=True, help="JSON {criterion: {passed, evidence}}")
            p.add_argument("--verification", type=Path, required=True, help="JSON {independent, by, verdicts}")
            p.add_argument("--command", required=True, help="the command that produced the evidence")
            p.add_argument("--campaign", type=Path, help="stage G4: the directory of the campaign it freezes "
                                                         "(CAMPAIGN_RULE)")
        if name == "addendum":
            p.add_argument("--record", type=Path, required=True, help="the record of the stage it carries over")
            p.add_argument("--pair", nargs=2, action="append", required=True, metavar=("OLD", "NEW"),
                           help="the --out of a run on the record's code and of the same run on the current code")
            p.add_argument("--command", required=True, help="the command that made the runs")
    a = parser.parse_args(argv)
    try:
        if a.action == "status":
            rows = status(a.results, a.protocol)
            print(json.dumps(rows, indent=1, ensure_ascii=False))
            return 0 if all(row["passed"] or "dropped" in row for row in rows) else 2
        if a.action == "require":
            require(a.results, a.protocol, a.stage)
            return 0
        if a.action == "addendum":
            path = write_addendum(a.results, a.protocol, a.stage, a.record, a.pair, a.command)
            print(json.dumps({"addendum": str(path), "record": str(a.record)}, indent=1, ensure_ascii=False))
            return 0
        path, why = write_record(a.results, a.protocol, a.stage, json.loads(a.criteria.read_text()),
                                 json.loads(a.verification.read_text()), a.command, campaign=a.campaign)
        values = json.loads(path.read_text())["values"]
        information = values.get("owner_information")  # Q24: shown to the owner.
        print(json.dumps({"record": str(path), "passed": not why, "problems": why,
                          **({"owner_information": information} if information is not None else {}),
                          **({"campaign": values["campaign"]} if "campaign" in values else {})},
                         indent=1, ensure_ascii=False))
        return 0 if not why else 2
    except ValueError as error:
        print("gates: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
