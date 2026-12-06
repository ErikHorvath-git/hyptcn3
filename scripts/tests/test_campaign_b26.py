"""scripts/campaign.py, package B26 (the lead's skeleton of G4 and G5, answers to Q118, Q120, Q121 and Q123): the
archive roots in their order (ROOTS_RULE), the features only below the floor of every root (FLOOR_RULE), the disk
estimate from the sessions of G2 (DISK_RULE), the inline G3b of the first groups of a campaign (G3B_INLINE_RULE) and
init of mode campaign before the record of G4 that names the campaign (STAGES_RULE).

The campaigns run on the harness of scripts/tests/kampan_v5.py (real runners, audits, archives and index, fake
lab); the disk of each root is a fake of shutil.disk_usage, every other path the real one. Only mechanics on
synthetic sessions; no number here is a measurement (HONESTY P4).
"""
import contextlib
from fractions import Fraction
import io
import json
from pathlib import Path
import re
import shutil
from types import SimpleNamespace

import pytest

from scripts import campaign as c
from scripts import collection
from scripts.collection_archive import FLOOR_RECORD, digest, read_json, write_new
from scripts.tests.kampan_v5 import TRACKED_LEDGER, Harness
from scripts.tests.test_multivm import no_inherited_lock  # noqa: F401 (autouse fixture: no inherited lock)

TRACKED = digest(TRACKED_LEDGER) if TRACKED_LEDGER.exists() else None


@pytest.fixture(autouse=True)
def _tracked_ledger_unchanged():
    """No test writes data/results/kniha_pecati.json or a record into the repository's data/results."""
    before = sorted(path.name for path in (c.ROOT / "data/results").glob("kampan_*.json"))
    yield
    assert (digest(TRACKED_LEDGER) if TRACKED_LEDGER.exists() else None) == TRACKED
    assert sorted(path.name for path in (c.ROOT / "data/results").glob("kampan_*.json")) == before


@pytest.fixture
def h(tmp_path, monkeypatch):
    harness = Harness(tmp_path, monkeypatch)
    monkeypatch.setattr(c, "RESULTS", tmp_path / "results")
    return harness


def ended_rehearsal(h, protocol, name):
    """An ended rehearsal of `protocol` as init --estimate-from reads it (scripts/tests/test_campaign_endings.py)."""
    directory = h.root / "rehearsals" / name
    (directory / "attempts").mkdir(parents=True)
    shutil.copyfile(protocol, directory / "protocol.json")
    write_new(directory / "campaign.json", {"schema": "hyptcn3/collection-campaign/1", "id": name, "mode": "rehearsal",
                                            "archive_compression": None, "vms": {"a": {}, "b": {}}})
    write_new(directory / "attempts" / "s0.done.json", {"session": "s0", "session_bytes": 1000, "archive_bytes": 1000})
    write_new(directory / "closed.json", {"reason": "the rehearsal ended"})
    return directory


def roots_that_fill(h, monkeypatch, usb, hdd):
    """The disks of the two roots: usb keeps its reserve for the next `usb` archives, then has no room; hdd keeps its
    floor of 100 GiB for the next `hdd` archives, then has no room; every other path is the real disk. Returns
    {root: archives still to come}, counted by every archive the runner makes (scripts/campaign.py archive_session)."""
    real, left, hdd_root = shutil.disk_usage, {"usb": usb, "hdd": hdd}, h.root / "archive-hdd"

    def usage(path):
        path = Path(path)
        if path == h.archive or h.archive in path.parents:
            return SimpleNamespace(free=10**12 if left["usb"] > 0 else 0)
        if path == hdd_root or hdd_root in path.parents:
            return SimpleNamespace(free=100 * 2**30 + 10**12 if left["hdd"] > 0 else 0)
        return real(path)
    monkeypatch.setattr(c.shutil, "disk_usage", usage)
    archive = c.archive_session

    def counted(source, destination, guard, **options):
        doc = archive(source, destination, guard, **options)
        left["usb" if h.archive in Path(destination).parents else "hdd"] -= 1
        return doc
    monkeypatch.setattr(c, "archive_session", counted)
    return left


def checkpoints(directory):
    """{session: checkpoint} of the accepted sessions of a campaign directory, in the order they were written."""
    found = [read_json(path) for path in (Path(directory) / "attempts").glob("*.done.json")]
    return {done["session"]: done for done in sorted(found, key=lambda done: done["date"])}


# ---------------------------------------------------------------- ROOTS_RULE and FLOOR_RULE

def test_the_sessions_fill_the_roots_in_order_and_below_the_floor_keep_their_features(h, monkeypatch):
    """ROOTS_RULE and FLOOR_RULE: init freezes the two roots in the order of ARCHIVE_ROOTS (usb with the protocol's
    min_free_gib, hdd above its floor of 100 GiB) and the mode below the floor; the first two sessions go to usb, the
    next two to hdd once usb has no room, and every later one, with no room on either, keeps its features only: its
    checkpoint states none (floor) with the sha256 of its floor record, its audited raw files are gone and its features
    stay; the campaign completes with its corpus, every reader takes the destination its checkpoint names, and
    verify-archives checks the archives and passes over the sessions below the floor."""
    protocol = h.protocol("koren-protocol", limit=0)
    directory = h.init(protocol, "rehearsal", "koren")
    manifest = read_json(directory / "campaign.json")
    min_free = collection.protocol(protocol)["min_free_gib"] * 2**30
    assert [(r["name"], r["root"], r["reserve_bytes"], r["dir"]) for r in manifest["archive_roots"]] == [
        ("usb", str(h.archive), min_free, str(h.archive / "campaigns" / "koren")),
        ("hdd", str(h.root / "archive-hdd"), 100 * 2**30, str(h.root / "archive-hdd" / "campaigns" / "koren"))]
    assert (manifest["archive_root"], manifest["archive_dir"]) == (str(h.archive), manifest["archive_roots"][0]["dir"])
    assert manifest["archive_floor"] == {"mode": "features_only", "rule": c.FLOOR_RULE}
    assert "g3b_inline" not in manifest  # A rehearsal has no trial groups.
    assert manifest["rules"]["roots"] == c.ROOTS_RULE and manifest["rules"]["g3b_inline"] == c.G3B_INLINE_RULE
    roots_that_fill(h, monkeypatch, usb=2, hdd=2)
    h.run(directory)
    done = checkpoints(directory)
    assert [d.get("archive_root") for d in done.values()][:4] == ["usb", "usb", "hdd", "hdd"]
    assert len(done) > 4 and all(d["archive"] == c.FLOOR for d in list(done.values())[4:])
    rows = {row["session_id"]: row for row in read_json(directory / "campaign.json")["sessions"]}
    for name, d in done.items():
        session = c.session_dir(manifest, rows[name])
        if d.get("archive") == c.FLOOR:
            assert d["destination"] is None and d["floor_sha256"] == digest(session / FLOOR_RECORD)
            assert not list((session / "raw").glob("*.vmicd")) and c.archive_dest(manifest, rows[name], directory) \
                is None
            floor = read_json(session / FLOOR_RECORD)
            assert floor["archive"] == "none (floor)" and digest(floor["features"]) == floor["features_sha256"]
        else:
            root = {r["name"]: r for r in manifest["archive_roots"]}[d["archive_root"]]
            where = Path(root["dir"]) / "collections" / rows[name]["vm"] / name
            assert d["destination"] == str(where) == str(c.archive_dest(manifest, rows[name], directory))
            assert d["manifest_sha256"] == digest(where / "archive-manifest.json")
            assert (session / "raw").is_symlink() and Path(c.os.readlink(session / "raw")) == where / "raw"
    assert (directory / "corpus.json").exists() or list(directory.glob("*index*.json"))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert c.main(["verify-archives", str(directory)]) == 0
    assert out.getvalue().count("verified ") == 4


def test_a_missing_root_on_turn_stops_the_archive_and_the_next_root_is_never_used(h, monkeypatch):
    """ROOTS_RULE: every root up to the one on turn is guarded first, in order; when usb, on turn, is missing the
    archive stops by name although hdd has room, nothing is archived and the session keeps its raw data; an archive
    already begun on hdd goes on there, where it began."""
    protocol = h.protocol("chyba-protocol", limit=0)
    directory = h.init(protocol, "rehearsal", "chyba")
    manifest, p = c.vm_view(*c.load_campaign(directory), "a")
    roots_that_fill(h, monkeypatch, usb=5, hdd=5)
    guarded = []

    def guard(root, mount):
        guarded.append(Path(root).name)
        if Path(root) == h.archive:
            raise ValueError("archive disk missing or mount identity changed; preserving local data")
    monkeypatch.setattr(c, "guard_mount", guard)
    made = []
    monkeypatch.setattr(c, "archive_session", lambda *a, **k: made.append(a) or {"bytes": 1})
    session = h.collections / "sezona"
    (session / "raw").mkdir(parents=True)
    (session / "raw" / "x.vmicd").write_bytes(b"synthetic image")
    with pytest.raises(ValueError, match="^archive disk missing or mount identity changed"):
        c.archive_capture(directory, manifest, session, p, audit=None)
    assert guarded == ["archive"] and made == [] and (session / "raw" / "x.vmicd").exists()
    begun = Path(manifest["archive_roots"][1]["dir"]) / "collections" / "a" / ".partial-sezona"
    begun.mkdir(parents=True)
    doc = c.archive_capture(directory, manifest, session, p, audit=None)
    assert (doc["root"], doc["destination"]) == ("hdd", str(begun.with_name("sezona")))
    assert made[0][1] == begun.with_name("sezona")


def test_an_incomplete_capture_below_the_floor_stops_and_keeps_its_raw_data(h, monkeypatch):
    """FLOOR_RULE: a capture without an audit has no features, so below the floor of every root it is neither archived
    nor deleted: the run stops by name and its raw data stay."""
    protocol = h.protocol("podlaha-protocol", limit=0)
    directory = h.init(protocol, "rehearsal", "podlaha")
    manifest, p = c.vm_view(*c.load_campaign(directory), "a")
    roots_that_fill(h, monkeypatch, usb=0, hdd=0)
    session = h.collections / "neuplna"
    (session / "raw").mkdir(parents=True)
    (session / "raw" / "x.vmicd").write_bytes(b"synthetic image")
    with pytest.raises(ValueError, match="ended incomplete below the floor of every archive root"):
        c.archive_capture(directory, manifest, session, p, audit=None)
    assert (session / "raw" / "x.vmicd").exists()


@pytest.mark.parametrize("roots, message", [
    (["--archive-root", "/tmp/plain"], "under protocol schema 3 each root is NAME=DIR"),
    (["--archive-root", "usb=/tmp/u", "--archive-root", "ssd=/tmp/s"], "unknown root ssd"),
    (["--archive-root", "usb=/tmp/u", "--archive-root", "usb=/tmp/v"], "names the root usb twice"),
    (["--archive-root", "usb=/tmp/u"], "misses the root hdd"),
    (["--archive-root", "usb=/tmp/u", "--archive-root", "hdd=/tmp/h", "--archive-on-system-disk"],
     "--archive-on-system-disk belongs to protocol schemas 1 and 2"),
], ids=["plain", "unknown", "twice", "missing", "system_disk"])
def test_init_takes_each_root_once_by_name(h, roots, message):
    """ROOTS_RULE: under protocol schema 3 init takes NAME=DIR once for each root of ARCHIVE_ROOTS; a plain path, an
    unknown name, a root twice, a missing one and --archive-on-system-disk are refused by name, nothing made."""
    protocol = h.protocol("korene-protocol", limit=0)
    argv = ["init", "--protocol", str(protocol), "--mode", "rehearsal", *roots, "--name", "korene",
            "--archive-compression", "none"]
    with pytest.raises(ValueError, match=re.escape(message)), contextlib.redirect_stdout(io.StringIO()):
        c.main(argv)
    assert not (h.base / "korene").exists()


# ---------------------------------------------------------------- DISK_RULE: the estimate from G2

CODE, OTHER = "a" * 64, "b" * 64


def g2_directory(tmp_path, p, sessions):
    """A directory of G2 with the records of python -m skuska.g2 block of `sessions`: (name, commit, kind, counted,
    archive bytes, stored bytes, shape changes); each session's protocol.json in its own directory."""
    g2 = tmp_path / "G2"
    (g2 / "zaznamy").mkdir(parents=True)
    for name, commit, kind, counted, original, stored, changes in sessions:
        session = tmp_path / "diag" / name
        session.mkdir(parents=True)
        (session / "protocol.json").write_text(json.dumps({**p, **changes}))
        write_new(g2 / "zaznamy" / f"{name}.json", {
            "schema": "hyptcn3/g2-session/1", "commit": commit, "commit_dirty": False,
            "values": {"kind": kind, "session_id": name, "counted": counted, "done": True,
                       "session_dir": str(session),
                       "archive": {"compression": "zstd", "bytes": original, "stored_bytes": stored}}})
    return g2


def test_the_estimate_from_g2_takes_the_largest_counted_session_on_the_code_times_its_margin(tmp_path, monkeypatch):
    """DISK_RULE (package B26, Q118): the seed is the largest original and the largest stored bytes of the counted
    deck sessions of G2 on the code --estimate-code, each times 1.2 rounded up, with the session of the largest
    stored bytes and the records' sha256; sessions on other code, not counted and of the parity are left out."""
    from scripts import gates
    p = collection.protocol(c.ROOT / "config/collection-v5.json")
    g2 = g2_directory(tmp_path, p, [("g2-a-e09-3", "c1", "deck", True, 45_000, 12_000, {}),
                                    ("g2-b-e10-2", "c1", "deck", True, 60_000, 11_000, {}),
                                    ("g2-a-e11-1", "c0", "deck", True, 90_000, 20_000, {}),
                                    ("g2-b-e12-2", "c1", "deck", False, 99_000, 30_000, {}),
                                    ("g2-a-w01-4", "c1", "parita", True, 99_000, 30_000, {})])
    monkeypatch.setattr(gates, "measurement_sha256_at", lambda commit: {"c1": CODE, "c0": OTHER}[commit])
    seed = c.g2_estimate(g2, CODE, p, "zstd")
    assert seed == {"source": "g2", "directory": str(g2), "measurement_sha256": CODE,
                    "records": {name: digest(g2 / "zaznamy" / name) for name in ("g2-a-e09-3.json",
                                                                                 "g2-b-e10-2.json")},
                    "accepted_sessions": 2, "session": "g2-a-e09-3", "margin": 1.2,
                    "session_bytes": 72_000, "archive_bytes": 14_400}
    assert c.G2_ESTIMATE_MARGIN == 1.2


@pytest.mark.parametrize("case, message", [
    ("code", "--estimate-code names the measurement code"),
    ("none", "no counted deck session of G2 on the measurement code"),
    ("compression", "has no archive with this campaign's compression none"),
    ("shape", "ran under another shape than this campaign: cycles"),
    ("empty", "no record of a session of G2"),
])
def test_the_estimate_from_g2_is_refused_by_name(tmp_path, monkeypatch, case, message):
    """DISK_RULE: a code that is no sha256, no counted session on the code, an archive of another compression, a
    session of another shape and a directory without records are refused by name."""
    from scripts import gates
    p = collection.protocol(c.ROOT / "config/collection-v5.json")
    sessions = [] if case == "empty" else [("g2-a-e09-3", "c1", "deck", True, 45_000, 12_000,
                                            {"cycles": 97} if case == "shape" else {})]
    g2 = g2_directory(tmp_path, p, sessions)
    monkeypatch.setattr(gates, "measurement_sha256_at", lambda commit: OTHER if case == "none" else CODE)
    with pytest.raises(ValueError, match=re.escape(message)):
        c.g2_estimate(g2, "x" if case == "code" else CODE, p, None if case == "compression" else "zstd")


def test_init_seeds_a_campaign_from_g2_with_its_code_and_refuses_the_one_without_the_other(h, monkeypatch, tmp_path):
    """DISK_RULE: init --estimate-from of a directory of G2 needs --estimate-code and freezes the seed of g2_estimate;
    --estimate-code beside a rehearsal is refused by name."""
    from scripts import gates
    protocol = h.protocol("g2-protocol", limit=3)
    p = collection.protocol(protocol)
    g2 = g2_directory(tmp_path, p, [("g2-a-e09-3", "c1", "deck", True, 4_000, 1_000, {})])
    monkeypatch.setattr(gates, "measurement_sha256_at", lambda commit: CODE)
    argv = ["init", "--protocol", str(protocol), "--mode", "campaign", *h.roots(), "--name", "z-g2",
            "--archive-compression", "zstd", "--estimate-from", str(g2)]
    with pytest.raises(ValueError, match="needs --estimate-code"), contextlib.redirect_stdout(io.StringIO()):
        c.main(argv)
    rehearsal = ended_rehearsal(h, protocol, "z-g2-generalka")
    with pytest.raises(ValueError, match="--estimate-code belongs to --estimate-from of the directory of G2"), \
            contextlib.redirect_stdout(io.StringIO()):
        c.main([*argv[:-1], str(rehearsal), "--estimate-code", CODE])
    with contextlib.redirect_stdout(io.StringIO()):
        c.main([*argv, "--estimate-code", CODE])
    seed = read_json(h.base / "z-g2" / "campaign.json")["disk_estimate"]["seed"]
    assert (seed["source"], seed["session_bytes"], seed["archive_bytes"]) == ("g2", 4_800, 1_200)


# ---------------------------------------------------------------- G3B_INLINE_RULE

@pytest.mark.parametrize("groups, trial", [(1, 1), (3, 1), (10, 3), (11, 4), (44, 14)])
def test_the_trial_groups_are_the_first_three_tenths_of_the_plan_rounded_up(groups, trial):
    """G3B_INLINE_RULE: ceil(0.3 x groups) groups in the order of the plan, counted exactly (0.3 x 10 is 3, not 4)."""
    planned = {"sessions": [{"group": f"g{i // 3}"} for i in range(3 * groups)]}
    assert c.trial_groups(planned) == [f"g{i}" for i in range(trial)]
    assert Fraction(str(c.G3B_INLINE_SHARE)) == Fraction(3, 10)


def test_the_inline_g3b_passes_once_every_session_of_the_trial_groups_is_finished(h):
    """G3B_INLINE_RULE: a campaign of mode campaign freezes its trial groups; once every session of them is finished
    the runner writes g3b_inline.json passed with the time, before the campaign goes on, and once."""
    protocol = h.protocol("skuska-protocol", limit=3)
    directory = h.init(protocol, "campaign", "skuska", estimate_from=ended_rehearsal(h, protocol, "skuska-generalka"))
    manifest = read_json(directory / "campaign.json")
    groups = list(dict.fromkeys(row["group"] for row in manifest["sessions"]))
    trial = groups[:-(-3 * len(groups) // 10)]
    assert manifest["g3b_inline"] == {"share": 0.3, "groups": trial, "rule": c.G3B_INLINE_RULE, "invalid_share": 0.15}
    assert manifest["rules"]["g3b_invalid"] == c.G3B_INVALID_RULE
    h.run(directory)
    record = read_json(directory / c.G3B_INLINE)
    assert (record["passed"], record["groups"], record["sessions"]) == (
        True, trial, sum(row["group"] in trial for row in manifest["sessions"]))
    trial_done = [d for d in checkpoints(directory).values()
                  if next(r for r in manifest["sessions"] if r["session_id"] == d["session"])["group"] in trial]
    assert record["date"] >= max(d["date"] for d in trial_done)


def test_an_ending_in_the_trial_groups_fails_the_inline_g3b_for_good(h, monkeypatch):
    """G3B_INLINE_RULE: the operator's stop during the first capture ends the campaign as stopped before the trial
    groups are finished, so g3b_inline.json holds failed with that kind and cause; the campaign resumes by
    RESUME_RULE (after the lead's answer) and completes, and the record stays failed."""
    protocol = h.protocol("stop-protocol", limit=3)
    directory = h.init(protocol, "campaign", "stop", estimate_from=ended_rehearsal(h, protocol, "stop-generalka"))
    asked = []

    def capture(a, p):
        h.capture(a, p)
        if p["vm"] == "a" and not asked:
            asked.append(c.request_stop(directory, "a", "the test's reason"))
    monkeypatch.setattr(collection, "run_session", capture)
    with contextlib.redirect_stdout(io.StringIO()):
        assert c.execute(directory, vm="a") == 0  # One runner to its stop, as the operator's stop finds it running.
    assert asked == [None] and h.status(directory, "a")["status"] == "stopped"
    record = read_json(directory / c.G3B_INLINE)
    assert (record["passed"], record["ending"]) == (False, "stopped") and "the test's reason" in record["cause"]
    monkeypatch.setattr(collection, "run_session", h.capture)
    h.run(directory)
    assert read_json(directory / c.G3B_INLINE) == record


# G3B_INVALID_RULE since the lead's answer to Q127: the rejections for invalid rows outside the event windows.

OVER_MAX = ("invalid_rows:over_max", "incomplete model inputs under the protocol's rule")  # A refusal acceptance gives.


def rejection(directory, session, group, minute, cause="audit_rejected", invalid=None):
    """A rejection record in attempts/ as scripts/campaign.py reject writes it, with only what G3B_INVALID_RULE reads:
    its session, group, cause and date, and `invalid` as its entry invalid_rows (none when None)."""
    write_new(c.rejection_file(directory, session), {
        "schema": "hyptcn3/campaign-rejection/1", "date": f"2026-12-06T12:{minute:02d}:00+00:00", "session": session,
        "group": group, "cause": cause, "reasons": ["synthetic"], **({} if invalid is None else {"invalid_rows": invalid})})


def test_the_inline_g3b_counts_the_rejections_for_invalid_rows_outside_the_windows_in_its_trial_groups(tmp_path):
    """G3B_INVALID_RULE: in the trial groups (g0 to g2, 9 planned sessions, the share 0.15 of them 1.35) a rejection
    counts when its audit refused invalid rows one of which lies outside every event window, or when its record cannot
    tell (no entry, no codes, no count); not one whose invalid rows all lie inside windows, one refused for another
    cause, an incomplete capture, or one outside the trial groups. Two counted rejections are more than 1.35, so the
    campaign stops; never once g3b_inline.json is written; a campaign.json without the share is refused by name."""
    directory = tmp_path / "campaign"
    (directory / "attempts").mkdir(parents=True)
    manifest = {"sessions": [{"session_id": f"s{i}", "group": f"g{i // 3}"} for i in range(30)],
                "g3b_inline": {"share": 0.3, "groups": ["g0", "g1", "g2"], "rule": c.G3B_INLINE_RULE,
                               "invalid_share": c.G3B_INVALID_SHARE}}
    assert c.G3B_INVALID_SHARE == 0.15
    rejection(directory, "s0", "g0", 1, invalid={"codes": ["invalid_rows:over_max"], "outside_events": 1})
    rejection(directory, "s3", "g1", 2, invalid={"codes": ["invalid_rows:over_max"], "outside_events": 0})
    rejection(directory, "s4", "g1", 3, invalid={"codes": [], "outside_events": 3})
    rejection(directory, "s6", "g2", 4, cause="capture_incomplete")
    rejection(directory, "s15", "g5", 5, invalid={"codes": ["invalid_rows:over_max"], "outside_events": 2})
    assert c.g3b_invalid_stop(directory, manifest) is None  # One counted rejection, not more than 1.35.
    for entry, counted in (({"codes": ["invalid_rows:over_max"], "outside_events": 1}, True),
                           ({"codes": ["invalid_rows:over_max"], "outside_events": 0}, False),
                           ({"codes": ["invalid_rows:over_max"], "outside_events": None}, True),
                           ({"codes": None, "outside_events": 0}, True), (None, True),
                           ({"codes": [], "outside_events": 2}, False)):
        assert c.invalid_outside({"cause": "audit_rejected", **({} if entry is None else {"invalid_rows": entry})}) \
            is counted
    assert c.invalid_outside({"cause": "capture_incomplete"}) is False
    rejection(directory, "s7", "g2", 6)  # Its record cannot tell: it counts.
    stop = c.g3b_invalid_stop(directory, manifest)
    assert stop == {"count": 2, "sessions": 9, "share": 0.15, "rejected": ["s0", "s7"]}
    assert c.g3b_invalid_cause(stop).startswith(
        "inline G3b: 2 of the 9 planned sessions of the trial groups rejected for invalid rows outside the event "
        "windows (s0, s7), more than the share 0.15 of them")
    write_new(directory / c.G3B_INLINE, {"passed": True})
    assert c.g3b_invalid_stop(directory, manifest) is None  # The inline G3b is decided.
    (directory / c.G3B_INLINE).unlink()
    with pytest.raises(ValueError, match="names no g3b_inline.invalid_share"):
        c.g3b_invalid_stop(directory, {**manifest, "g3b_inline": {"share": 0.3, "groups": ["g0", "g1", "g2"]}})
    assert c.g3b_invalid_stop(directory, {**manifest, "g3b_inline": None}) is None  # A rehearsal has no trial.


@pytest.mark.parametrize("count, stops", [(3, False), (4, True)])
def test_the_share_of_the_inline_g3b_is_exact_and_more_than_it_stops(tmp_path, count, stops):
    """G3B_INVALID_RULE: 'more than 15 %' of 20 planned trial sessions is more than 3, counted exactly."""
    directory = tmp_path / "campaign"
    (directory / "attempts").mkdir(parents=True)
    manifest = {"sessions": [{"session_id": f"s{i}", "group": "g0"} for i in range(20)],
                "g3b_inline": {"share": 0.3, "groups": ["g0"], "rule": c.G3B_INLINE_RULE, "invalid_share": 0.15}}
    for i in range(count):
        rejection(directory, f"s{i}", "g0", i, invalid={"codes": ["invalid_rows:over_max"], "outside_events": 1})
    assert (c.g3b_invalid_stop(directory, manifest) is not None) is stops


def test_the_inline_g3b_stops_the_campaign_past_its_share_of_rejections_for_invalid_rows_outside_the_windows(h):
    """G3B_INVALID_RULE through the runners: in a campaign of mode campaign the audit refuses sessions of the trial
    groups for invalid rows, the first of them with every invalid row inside an event window and the others with one
    outside; each is replaced (REPLACEMENT_RULE) and its rejection record keeps the codes and the count; once the
    counted ones are more than 0.15 of the planned sessions of the trial groups the campaign ends stopped with the
    cause of the rule, which names them and not the one inside the windows, the stop is a deviation of its record, and
    g3b_inline.json holds failed with that kind and cause. A plain run is refused by name (RESUME_RULE: a stop and a
    question); with the written cause (the lead's answer) the campaign resumes and completes, and the record of the
    inline G3b stays failed."""
    protocol = h.protocol("invalid-protocol", limit=8)
    directory = h.init(protocol, "campaign", "invalid",
                       estimate_from=ended_rehearsal(h, protocol, "invalid-generalka"))
    manifest = read_json(directory / "campaign.json")
    trial = set(manifest["g3b_inline"]["groups"])
    rows = [r for r in manifest["sessions"] if r["group"] in trial]
    unique = [r for r in rows if sum((x["group"], x["scenario"]) == (r["group"], r["scenario"]) for x in rows) == 1]
    needed = int(Fraction(3, 20) * len(rows)) + 1  # The first count more than 0.15 of the planned trial sessions.
    assert needed + 1 <= len(unique) and needed + 1 <= 8
    inside, counted = unique[0], unique[1:needed + 1]
    for row, outside in ((inside, 0), *((row, 1) for row in counted)):
        key = ("invalid", row["group"], row["scenario"], 1)
        h.reject.add(key)
        h.codes[key], h.outside[key] = OVER_MAX, outside
    statuses, refused = h.run_to_end(directory)
    ending = c.latest_ending(directory)
    said = (f"inline G3b: {needed} of the {len(rows)} planned sessions of the trial groups rejected for invalid rows "
            "outside the event windows (")
    assert ending["ending"] == "stopped" and said in ending["cause"]
    assert {state["status"] for state in statuses.values()} == {"stopped"}
    assert refused and all("stopped early" in text and "--cause TEXT" in text for _, text in refused)
    named = ending["cause"].split(said, 1)[1].split("), more than the share 0.15 of them", 1)[0].split(", ")
    assert sorted(named) == sorted(row["session_id"] for row in counted)
    record = read_json(directory / c.G3B_INLINE)
    assert (record["passed"], record["ending"], record["cause"]) == (False, "stopped", ending["cause"])
    own, = [event for event in read_json(c.RESULTS / ending["record"])["values"]["deviations"]
            if event["event"] == "g3b_invalid"]
    assert (own["cause"], own["decision"]["count"], own["decision"]["sessions"]) == (ending["cause"], needed, len(rows))
    kept = {r["session"]: r["invalid_rows"] for r in c.rejections(directory)}
    assert all(kept[row["session_id"]] == {"codes": ["invalid_rows:over_max"], "outside_events": 1}
               for row in counted)
    assert kept.get(inside["session_id"], {"codes": ["invalid_rows:over_max"], "outside_events": 0}) == {
        "codes": ["invalid_rows:over_max"], "outside_events": 0}  # Rejected and not counted, unless after the stop.
    assert c.early_stop_restart(directory) is None  # The count of the early stop does not restart at this stop.
    with contextlib.redirect_stdout(io.StringIO()):
        assert c.execute(directory, vm="a", stop_after=1,
                         cause="the lead's answer to the question of the stop (synthetic cause of the test)") == 0
    h.run(directory)
    assert read_json(directory / c.G3B_INLINE) == record


# STAGES_RULE since the lead's answer to Q123: init of mode campaign before the record of G4, which names the campaign.

def test_init_of_mode_campaign_stands_on_g0_to_g2_and_its_runs_on_the_record_of_g4_that_names_it(h):
    """STAGES_RULE (the lead's answer to Q123): init of mode campaign asks the stages before G4 (G0, G1 and G2) and
    never the record of G4, which names the campaign init writes (scripts/gates.py CAMPAIGN_RULE); its runners ask G5
    and require_campaign with the campaign's directory and its frozen protocol, and the campaign completes."""
    protocol = h.protocol("g4-protocol", limit=3)
    h.label = "init"
    directory = h.init(protocol, "campaign", "g4", estimate_from=ended_rehearsal(h, protocol, "g4-generalka"))
    assert [g["stage"] for g in h.gates if g["label"] == "init"] == ["G4"] and h.named == []
    h.label = "run"
    h.run(directory)
    assert {g["stage"] for g in h.gates if g["label"] == "run" and g["phase"] == "campaign"} == {"G5"}
    assert {(n["campaign"], n["protocol_sha256"], n["phase"]) for n in h.named} == {
        ("g4", digest(directory / "protocol.json"), "campaign")}
    assert {h.status(directory, vm)["status"] for vm in ("a", "b")} == {"complete"}


def test_launch_and_run_refuse_a_campaign_the_record_of_g4_does_not_name(h, monkeypatch):
    """STAGES_RULE and scripts/gates.py CAMPAIGN_RULE: when require_campaign refuses the campaign, launch refuses it by
    name before any unit starts, and so does the runner before any labctl command (its error, as every error of the
    runner, ends the campaign as stopped)."""
    from scripts import gates
    protocol = h.protocol("bez-g4-protocol", limit=3)
    directory = h.init(protocol, "campaign", "bez-g4",
                       estimate_from=ended_rehearsal(h, protocol, "bez-g4-generalka"))

    def refuse(results, path, campaign):
        raise ValueError(f"campaign {Path(campaign).name} is not the campaign that the record of G4 names")
    monkeypatch.setattr(gates, "require_campaign", refuse)
    monkeypatch.setattr(c.subprocess, "run", lambda *a, **k: pytest.fail("no unit may start"))
    reason = ("^a campaign of mode campaign starts on valid readiness records of G0, G1, G2 and G4: campaign bez-g4 "
              "is not the campaign that the record of G4 names$")
    calls = len(h.lab.calls)
    for start in (lambda: c.launch(directory), lambda: c.execute(directory, vm="a")):
        with pytest.raises(ValueError, match=reason), contextlib.redirect_stdout(io.StringIO()):
            start()
    assert len(h.lab.calls) == calls and h.captures == []
