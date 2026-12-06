"""State of the guest for a group (proposal 5.4; lab/guest_state.py reset, pretouch, levels; lab/seed.py).

The same seed gives the same seeded level; reset loads it and replaces the documents; pretouch lets one process
touch the memory of the largest event; levels reports what a session starts from. psql, runuser and /proc are
fakes; the memory program itself runs, with a small size.
"""
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guest_state  # noqa: E402
import udalosti  # noqa: E402

SMALL = {"products": 20, "customers": 4, "employees": 2, "documents": 3, "orders": 5, "carts": 2}


@pytest.fixture
def seed(monkeypatch):
    """lab/seed.py with small counts; imported here because the module is new in B5."""
    import seed as module
    monkeypatch.setattr(module, "SIZES", SMALL)
    monkeypatch.setattr(module, "PBKDF2_ITERATIONS", 1000)
    return module


def test_same_seed_gives_the_same_level_and_another_seed_another(seed):
    first, again, other = seed.generate(11), seed.generate(11), seed.generate(12)
    assert seed.digest(first) == seed.digest(again) != seed.digest(other)
    assert [len(first[t]) for t in ("products", "customers", "employees", "orders", "documents")] == [20, 4, 2, 5, 3]
    script = seed.sql_script(first, 1_800_000_000)
    assert script.startswith("BEGIN;\nTRUNCATE ") and script.endswith("COMMIT;\n")
    assert script.count("\\.\n") == 7 and "COPY products (id, name, category, description, price_cents)" in script
    assert all(seed.STATIC_MIN <= size <= seed.STATIC_MAX for _, size in seed.static_files(0))
    sizes = sorted(size for _, size in seed.static_files(0))
    assert len(sizes) == 200 and (sizes[0], sizes[-1]) == (300, 2 << 20)


def test_reset_loads_the_seeded_level_and_replaces_everything_written_since(seed, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(guest_state, "DATA", tmp_path)
    for directory in ("docs", "reports", "logs", "spool/queued", "spool/running", "spool/failed", "static"):
        (tmp_path / directory).mkdir(parents=True)
    for leftover in ("docs/99.bin", "reports/r.csv.gz", "logs/docs.log", "spool/queued/r.json", "static/000.css"):
        (tmp_path / leftover).write_bytes(b"from the last group")
    scripts = []

    def run(*args, check=True, input=None, timeout=120):
        assert args[:4] == ("runuser", "-u", "hyptcnlab", "--") and "psql" in args, args
        scripts.append(input)
        return ""
    monkeypatch.setattr(guest_state, "run", run)
    monkeypatch.setattr(guest_state.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()))
    guest_state.main(["reset", "--seed", "11"])
    record = json.loads(capsys.readouterr().out)
    data = seed.generate(11)
    assert record["data_sha256"] == seed.digest(data) and record["seed"] == 11
    assert len(scripts) == 1 and scripts[0] == seed.sql_script(data, record["started_unix"])
    docs = {p.name: p.read_bytes() for p in (tmp_path / "docs").iterdir()}
    assert docs == {f"{d['id']}.bin": seed.document_content(11, d["id"], d["bytes"]) for d in data["documents"]}
    assert [p.name for p in tmp_path.rglob("*") if p.is_file() and "docs" not in p.parts] == ["000.css"]
    with pytest.raises(SystemExit):
        guest_state.main(["reset", "--seed", "x"])


def test_a_segment_drops_the_reports_a_run_left_queued_and_counts_them(tmp_path, monkeypatch):
    """Q116 (package B25): segment, the boundary of a run, prints drop_queued_reports() as reports_dropped; it removes
    every queued report and leaves the running and the finished ones."""
    import inspect
    monkeypatch.setattr(guest_state, "DATA", tmp_path)
    for directory in ("spool/queued", "spool/running", "reports"):
        (tmp_path / directory).mkdir(parents=True)
    for name in ("spool/queued/a.json", "spool/queued/b.json", "spool/running/c.json", "reports/d.csv.gz"):
        (tmp_path / name).write_text("{}")
    assert guest_state.drop_queued_reports() == 2 and guest_state.drop_queued_reports() == 0
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()) == [
        "reports/d.csv.gz", "spool/running/c.json"]
    assert '"reports_dropped": drop_queued_reports()' in inspect.getsource(guest_state.segment)


def test_the_memory_program_touches_its_memory(monkeypatch):
    monkeypatch.setattr(udalosti, "LOAD_MIB", 16)  # The size of the program, not of the event.
    subprocess.run([sys.executable, "-c", udalosti.load_program(0)], check=True)
    assert resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss >= 16 << 10


def test_zataz_pamate_touches_its_memory_in_steps_over_its_ramp_and_holds_it():
    """Q116 (package B25): the event runs LOAD_RAMP_PROGRAM, which touches LOAD_MIB in LOAD_MIB / LOAD_STEP_MIB equal
    steps, one at the start of each equal part of LOAD_RAMP_S, then holds it: 100 MiB in one collection interval
    (the protocol's interval_s) instead of 400 at once, all of it before the shortest occurrence ends
    (events.duration_s), whose stop checks the effect (LOAD_MIN_KIB). Pretouch still touches it at once."""
    protocol = json.loads((Path(__file__).resolve().parents[2] / "config/collection-v5.json").read_text())
    steps = udalosti.LOAD_MIB // udalosti.LOAD_STEP_MIB
    assert steps * udalosti.LOAD_STEP_MIB == udalosti.LOAD_MIB == 400 and udalosti.LOAD_RAMP_S == 20
    assert udalosti.LOAD_MIB * protocol["interval_s"] / udalosti.LOAD_RAMP_S == 100
    assert udalosti.LOAD_RAMP_S < protocol["events"]["duration_s"][0]
    assert udalosti.load_ramp_command(3600) == ["runuser", "-u", "nobody", "--", "python3", "-c",
                                                udalosti.LOAD_RAMP_PROGRAM, "400", "20", "20", "3600"]
    started, rss = time.monotonic(), []
    with subprocess.Popen([sys.executable, "-c", udalosti.LOAD_RAMP_PROGRAM, "16", "4", "0.8", "0.3"]) as program:
        while program.poll() is None:
            try:  # VmRSS of the program while it runs, in KiB.
                rss.append(int((Path("/proc") / str(program.pid) / "status").read_text().split("VmRSS:")[1].split()[0]))
            except (OSError, IndexError, ValueError):
                pass
            time.sleep(.02)
    assert program.returncode == 0 and time.monotonic() - started >= .8 + .3
    assert max(rss) >= 16 << 10 and min(rss) < 16 << 10  # It grew to all of it, not all at once.


def test_the_ramp_touches_one_step_at_a_time():
    """Q116 (package B25), the second finding of the ninth verification of G0: a program that touched every step at
    once and then slept passed the test above, since the interpreter's own RSS lies below its 16 MiB. Here a step (32
    MiB) is larger than the interpreter, so RSS crosses 40 MiB only with the first step and 100 MiB only with the
    third, and the third comes at least one part of the ramp (0.4 s) after the first; a slower host only stretches
    the gap."""
    started, rss = time.monotonic(), []
    with subprocess.Popen([sys.executable, "-c", udalosti.LOAD_RAMP_PROGRAM, "128", "32", "1.6", "0.2"]) as program:
        while program.poll() is None:
            try:  # (seconds since the start, VmRSS in KiB) while the program runs.
                rss.append((time.monotonic() - started,
                            int((Path("/proc") / str(program.pid) / "status").read_text().split("VmRSS:")[1].split()[0])))
            except (OSError, IndexError, ValueError):
                pass
            time.sleep(.01)
    assert program.returncode == 0 and max(kib for _, kib in rss) >= 128 << 10
    first = next(t for t, kib in rss if kib >= 40 << 10)
    third = next(t for t, kib in rss if kib >= 100 << 10)
    assert third - first >= .4, (first, third)


@pytest.mark.parametrize("peak_kib,touched", [(410_000, True), (200_000, False)])
def test_pretouch_runs_the_program_of_the_largest_event_once(monkeypatch, capsys, tmp_path, peak_kib, touched):
    (tmp_path / "meminfo").write_text("MemTotal: 2000000 kB\nMemAvailable: 1500000 kB\n")
    monkeypatch.setattr(guest_state, "PROC", tmp_path)
    runs = []
    monkeypatch.setattr(guest_state.subprocess, "run",
                        lambda argv, **kw: runs.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))
    monkeypatch.setattr(guest_state.resource, "getrusage", lambda who: SimpleNamespace(ru_maxrss=peak_kib))
    if touched:
        guest_state.main(["pretouch"])
    else:
        with pytest.raises(SystemExit, match="did not touch"):
            guest_state.main(["pretouch"])
    assert runs == [["runuser", "-u", "nobody", "--", "python3", "-c", udalosti.load_program(0)]]
    record = json.loads(capsys.readouterr().out)
    assert record["mib"] == udalosti.LOAD_MIB == 400 and record["touched"] is touched


def test_levels_reports_processes_memory_database_and_files(tmp_path, monkeypatch, capsys):
    proc, data = tmp_path / "proc", tmp_path / "data"
    for pid, threads in ((1, 1), (200, 12)):
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "status").write_text(f"Name:\tx\nThreads:\t{threads}\n")
    (proc / "meminfo").write_text("MemTotal: 2000000 kB\nMemAvailable: 1500000 kB\nSwapTotal: 0 kB\n")
    (proc / "loadavg").write_text("0.10 0.20 0.30 1/100 4242\n")
    (proc / "modules").write_text("virtio_net 61440 0 - Live 0x0\n")  # Package B9: levels reads it as well.
    (data / "docs").mkdir(parents=True)
    (data / "docs" / "1.bin").write_bytes(b"x" * 10)
    monkeypatch.setattr(guest_state, "PROC", proc)
    monkeypatch.setattr(guest_state, "DATA", data)
    monkeypatch.setattr(guest_state, "run", lambda *args, **kw: "5000|2000|200|3000|1|7500|300|500|9000000|25\n")
    guest_state.main(["levels"])
    record = json.loads(capsys.readouterr().out)
    assert (record["processes"], record["threads"]) == (2, 13)
    assert record["meminfo_kb"]["MemAvailable"] == 1500000 and record["loadavg"] == ["0.10", "0.20", "0.30"]
    assert record["database"] == dict(zip(guest_state.LEVEL_NAMES, (5000, 2000, 200, 3000, 1, 7500, 300, 500,
                                                                     9000000, 25)))
    assert record["files"]["documents"] == {"files": 1, "bytes": 10} and record["files"]["reports"]["files"] == 0


class Vanished:
    """A path of a listing whose file is removed before its stat (package B13: the worker prunes the oldest reports
    beyond 100 while levels runs): an is_file before the removal still saw a file, the stat finds none."""

    def __init__(self, path, error=FileNotFoundError):
        self.path, self.error = path, error

    def is_file(self):
        return True

    def stat(self):
        raise self.error(2, os.strerror(2), str(self.path))


class Listing:
    """A directory whose glob lists `paths` (each a pathlib.Path or a Vanished)."""

    def __init__(self, *paths):
        self.paths = paths

    def glob(self, pattern):
        return list(self.paths)


def test_files_skips_a_path_that_vanishes_before_its_stat_and_raises_any_other_error(tmp_path):
    """The long run dokazy/G2/behy/08-long-b-corp_high (package B13): a report removed between the listing and its stat
    ended a whole levels call with FileNotFoundError. Each path now counts by its own single stat: one that vanished is
    skipped, the rest are counted with their bytes; a directory is no file; every other error still raises."""
    (tmp_path / "a.csv.gz").write_bytes(b"x" * 10)
    (tmp_path / "b.csv.gz").write_bytes(b"y" * 32)
    (tmp_path / "sub").mkdir()
    listed = sorted(tmp_path.glob("*"))
    assert guest_state.files(tmp_path) == {"files": 2, "bytes": 42}
    assert guest_state.files(Listing(*listed, Vanished(tmp_path / "c.csv.gz"))) == {"files": 2, "bytes": 42}
    assert guest_state.files(Listing(Vanished(tmp_path / "c.csv.gz"))) == {"files": 0, "bytes": 0}
    with pytest.raises(PermissionError):
        guest_state.files(Listing(*listed, Vanished(tmp_path / "d.csv.gz", PermissionError)))
