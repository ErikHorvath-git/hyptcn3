"""The driver of the dummy tests of protocol v6 (phase G; the lead's design ~/hyptcn3-logs/v6/NAVRH_PROTOKOL_V6_PREVADZKA.sk.md
section 6, assignment ZADANIE_G_2026-12-24 section 2.7). A dummy test NEVER COUNTS towards a dataset.

    sudo .venv/bin/python -m skuska.dummy_v6 run --protocol config/dummy-v6.json --test D1 --runs 3 [--cycles 720]
         [--vms v6a,v6b] [--scenarios v6a=eshop_low:corp_high:eshop_high,v6b=corp_low] [--scale V3=2,H=2]
         [--no-events] [--controls-run N] [--raw keep|move|delete] [--stagger v6b=900] [--hdd-output v6b]

TEST_RULE: one test is one boot of every VM (the group start of the campaign, scripts/campaign.py start_steps: labctl
stop, start, reset to the seeded level, pretouch, the step clock; the database is reset only here, at the start of
the test, never between its runs: the design's section 5 keeps it growing) and `runs` runs after each other, the VMs
collected at the same time, each by its own collector (scripts/collection.py run --role diagnostic, as root, the
output under data/collections/dummy-v6/<test>/<vm>, never data/results). Every run of a VM gets three events drawn by
the protocol's events section (collection.diagnostic_events checks them as it checks every --events) unless
--no-events; the run named by --controls-run gets controls instead, also with --no-events (CONTROLS_RUN_RULE). Beside
the runs:
  - the noise plan of the whole test (scripts/sum_v6.py plan_test), drawn before the first run and written to
    plan_sumu.jsonl, and per run and VM its executor (sum_v6 run, as the VM's owner) from the run's measurement start;
    HOST_RULE: the host steps H (planned into the sessions of the first VM) run in an executor of their own from the
    first VM's measurement start to the end of the whole run (sum_v6 run --only-host, sum_vykonany_h.jsonl), so the
    end of the first VM's session does not take the host noise of the others with it (D1 run 3: v6a's generator
    died, its executor stopped and H zaloha_vm and davka_cpu never ran beside v6b); D0 keeps them in the first VM's
    executor (its D0 sequence);
  - the V0 background of every VM (sum_v6 background, as the VM's owner) over the whole test;
  - the archiver (H): after a run, as the next one collects, the audit of each session (scripts/collection.py audit,
    as the owner under nice and ionice, as the campaign runs it), the v6 audit (scripts/audit_v6.py), the size of the
    session's raw/ compressed as the cold packs of v5 compress it (tar | zstd -9 --long=30 -T1, counted, not kept) and
    then raw/ by --raw: keep it, move it to the HDD (RAW_HOME, the default without the owner's consent) or delete it
    (only with the owner's consent, which the operator names in --raw delete).
CONTROLS_RUN_RULE (the lead's requirement for D1R: the controls and their protected windows checked in the field): with
--controls-run N (1 to --runs; 0 or absent: none, and never in D0) every VM's session of run N is a run of controls
as a session of role test_controls is: no events and controls.slots_per_session controls (3), each a kind of
controls.kinds at most once, at least one of class A and at least one of class B (with one of the kind's doses), of
polarity control, drawn from the session's stream; their times are drawn as the events' are and checked by
collection.diagnostic_controls (the rule of every --controls), which the collector checks again. sessions.json
records them as session.json does, so the noise plan (sum_v6.plan_test, its protected windows) keeps the V2 and V3
steps out of [start - exclusion_s[0], end + exclusion_s[1]] of each, as of an event.
STAGGER_RULE (the lead's note of 2026-12-24T20:25:25Z, point 2b): --stagger VM=S starts the VM's capture of every run S
seconds after the run starts, so the full snapshots of the collectors (every 1800 s) do not fall together; a run ends
when its last VM ends. HDD_RULE (the same point): --hdd-output VM puts the VM's output on the HDD (RAW_HOME/<test>/<vm>,
the place --raw move uses, which the owner's consent dummy_mazanie covers too) and links <test>/<vm> to it, to
measure the collector's output apart from the SSD of the qcow2 images. SPACE_RULE: a run starts only when every disk
its VMs write to holds the collector's reserve and the raw/ of the run's scenarios there (RUN_RAW_GIB). NOFILE_RULE:
the driver raises its limit of open files to the largest max_concurrent of the protocol's profiles and a margin before
the first run, and refuses unless a plain child of the driver sees it: the collector runs as the driver's child and
starts the traffic generator as its own (collection.start_child), both as root, so both inherit it (D1 run 3: the
generator of eshop_high reached the 1024 a unit gets and died). The probe never goes through runuser: runuser resets
RLIMIT_NOFILE (util-linux 2.38 and later, runuser(1)), and so the probe of D2 at 2026-12-25T04:35:17Z, run as the owner,
stopped the driver at its start. The v6 audit of each session gets every
other session of the test as a peer (ZBERAC_IO_RULE of scripts/audit_v6.py).
Every step leaves a line in <test>/dummy_v6.jsonl and the summary in <test>/summary.json; nothing here writes
data/results/. ERROR_RULE: an exception that ends the driver is written there too (test-error: its type, message and
traceback), since the journal of the root unit is closed to the operator (D2 2026-12-25T04:35:17Z ended right after
test-start and its cause stayed in the journal). The driver runs as root (the eBPF capture needs it) and gives every file it creates to the operator.
"""
import argparse
import hashlib
import json
import os
import random
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

from scripts import campaign, collection, protocol_v5, sum_v6
from scripts.audit_selftest import measurement_sha256

ROOT = Path(__file__).resolve().parents[1]
BASE = collection.COLLECTIONS / "dummy-v6"
RAW_HOME = Path("/home/eh/hyptcn3-v6-dummy-raw")  # On sdb (the HDD); --raw move puts raw/ here.
PYTHON = str(ROOT / ".venv/bin/python")
ZSTD = ["zstd", "-q", "-9", "--long=30", "-T1", "-c"]  # The codec of the cold packs of v5 (dokazy/K, Pokyn K).
RUN_SLACK_S = 1800  # Beyond warmup and cycles, what a run may take (preflight, segment, journal).


def utc(unix=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if unix is None else unix))


def stamp():
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


class Test:
    def __init__(self, args, p):
        self.args, self.p = args, p
        self.id = f"dummy-v6-{args.test.lower()}-{stamp()}"
        self.dir = BASE / self.id
        self.log_lock = threading.Lock()
        # One audit, compression or move on the host at a time (as v5: skuska/g2.py host_audit_lock): two VMs, two
        # collectors and two audits together would leave the host's memory short (15.5 GiB, MemAvailable ~4.3 GB
        # with one VM collected and audited in v5, dennik/K.md).
        self.archive_lock = threading.Lock()
        self.halt = threading.Event()
        self.uid = int(os.environ.get("SUDO_UID", os.getuid()))
        self.gid = int(os.environ.get("SUDO_GID", os.getgid()))
        self.vms = args.vms.split(",")
        self.stagger, self.hdd = parse_stagger(getattr(args, "stagger", ""), self.vms), \
            parse_vms(getattr(args, "hdd_output", ""), self.vms)
        self.summary = {"schema": "hyptcn3/dummy-v6-test/1", "test": args.test, "id": self.id, "dataset": "none",
                        "protocol": str(args.protocol), "protocol_sha256": collection.digest(args.protocol),
                        "commit": git("rev-parse", "HEAD"), "dirty": bool(git("status", "--porcelain")),
                        "measurement_sha256": measurement_sha256(), "runs": [], "started": utc()}

    # -- files ---------------------------------------------------------------------------------------------------
    def own(self, path):
        if os.geteuid() == 0:
            os.chown(path, self.uid, self.gid)

    def mkdir(self, path):
        path = Path(path)
        for parent in reversed([path, *path.parents]):
            if not parent.exists():
                parent.mkdir()
                self.own(parent)
        return path

    def log(self, event, **values):
        with self.log_lock:
            path = self.dir / "dummy_v6.jsonl"
            new = not path.exists()
            with path.open("a") as out:
                out.write(json.dumps({"date": utc(), "event": event, **values}, sort_keys=True, default=str) + "\n")
            if new:
                self.own(path)
        print(f"{utc()} {event} {json.dumps(values, default=str)[:300]}", flush=True)

    def write(self, name, doc):
        path = self.dir / name
        path.write_text(json.dumps(doc, indent=1, sort_keys=True, default=str) + "\n")
        self.own(path)
        return path

    # -- children ------------------------------------------------------------------------------------------------
    def as_owner(self, command):
        return collection.user_command(command)

    def child(self, command, log, timeout):
        """rc of a child with its output in `log` (the campaign's run_child: own session, a timeout, a stop)."""
        log = Path(log)
        rc = campaign.run_child(command, log, timeout=timeout, guard=self.guard)
        self.own(log)
        return rc

    def guard(self):
        if self.halt.is_set():
            raise InterruptedError("dummy test halted")

    # -- the test ------------------------------------------------------------------------------------------------
    def readiness(self):
        if not collection.is_dummy(self.p):
            raise ValueError('the dummy driver takes only a protocol with "dataset": "none"')
        problems = sum_v6.v6_problems(self.p)
        if problems:
            raise ValueError("; ".join(problems))
        from scripts.audit_selftest import require_selftest
        require_selftest(self.args.protocol, collection.dummy_selftests(self.p))
        if os.geteuid() != 0:
            raise ValueError("the eBPF capture needs root: run the driver through sudo")
        for vm in self.vms:
            collection.for_vm(self.p, vm)

    def start_vm(self, vm):
        """TEST_RULE: the group start of the campaign, once per test and VM, with the reset to the seeded level."""
        pv = collection.for_vm(self.p, vm)
        directory = self.mkdir(self.dir / "start" / vm)
        self.mkdir(directory / "logs")
        steps = []
        for verb in ("stop", "start"):
            steps.append({"step": verb, "date": utc(), "printed": campaign.lab_step(directory, pv, verb)})
        qemu = collection.qemu_process(pv["domain"])
        seed = protocol_v5.reset_seed(self.p)
        reset = campaign.guest_record(campaign.lab_step(directory, pv, "reset", "--seed", str(seed)), "reset",
                                      "hyptcn3/guest-reset/1")
        pretouch = campaign.guest_record(campaign.lab_step(directory, pv, "pretouch"), "pretouch",
                                         "hyptcn3/guest-pretouch/1")
        clock = campaign.group_clock(directory, pv)
        identity = collection.guest_identity(pv)
        for log in (directory / "logs").iterdir():
            self.own(log)
        record = {"vm": vm, "domain": pv["domain"], "qemu": qemu, "identity": identity, "reset": reset,
                  "pretouch": pretouch, "clock": clock, "steps": [s["step"] for s in steps]}
        self.write(f"start_{vm}.json", record)
        self.log("vm-started", vm=vm, boot_id=identity["boot_id"], qemu=qemu)
        return record

    def draw_events(self, rng):
        """Three events of the protocol's types, checked by collection.diagnostic_events (the rule of every
        --events); None with --no-events."""
        if self.args.no_events:
            return None
        e, length = self.p["events"], self.args.cycles * self.p["interval_s"]
        types = sorted(e["types"])
        for _ in range(500):
            starts, items, t = [], [], e["first_s"]
            for kind in rng.sample(types, 3):
                duration = round(rng.uniform(*e["duration_s"]), 3)
                t = round(t + rng.uniform(0, 600), 3)
                items.append({"type": kind, "start_s": t, "duration_s": duration})
                t = t + duration + e["min_gap_s"]
            try:
                collection.diagnostic_events(self.p, json.dumps(items), self.args.cycles)
            except ValueError:
                continue
            if items[-1]["start_s"] + items[-1]["duration_s"] + e["tail_s"] <= length:
                return items
        raise ValueError("no three events fit the protocol's events rule in 500 draws")

    def draw_controls(self, rng):
        """CONTROLS_RUN_RULE: slots_per_session controls of distinct kinds, at least one of class A and at least one of
        class B (a dose of the kind's doses), polarity control, as collection.diagnostic_controls states them."""
        c, e = self.p["controls"], self.p["events"]
        slots = c["slots_per_session"]
        by_class = {cls: sorted(k for k, v in c["kinds"].items() if v["class"] == cls) for cls in ("A", "B")}
        if slots < 2 or not by_class["A"] or not by_class["B"]:
            raise ValueError("a run of controls needs at least two slots and kinds of class A and of class B")
        kinds = [rng.choice(by_class["A"]), rng.choice(by_class["B"])]
        kinds += rng.sample(sorted(set(c["kinds"]) - set(kinds)), slots - 2)
        rng.shuffle(kinds)
        doses = {kind: None if c["kinds"][kind]["doses"] is None else rng.choice(c["kinds"][kind]["doses"])
                 for kind in kinds}
        # The paired negatives are left out of a dummy test: it checks only that controls run and their windows hold.
        for _ in range(500):
            items, t = [], e["first_s"]
            for kind in kinds:
                duration = round(rng.uniform(*c["duration_s"]), 3)
                t = round(t + rng.uniform(0, 600), 3)
                items.append({"kind": kind, "polarity": "control", "dose": doses[kind], "start_s": t,
                              "duration_s": duration})
                t = t + duration + e["min_gap_s"]
            try:
                return collection.diagnostic_controls(self.p, json.dumps(items), self.args.cycles)
            except ValueError:
                continue
        raise ValueError(f"no {slots} controls fit the protocol's controls rule in 500 draws")

    def sessions(self):
        """The runs of the test: [{id, vm, run, scenario, seed, events, controls, length_s}] in the order they run;
        every VM's session of run --controls-run holds controls and no events (CONTROLS_RUN_RULE)."""
        out, controls_run = [], self.args.controls_run
        if type(controls_run) is not int or not 0 <= controls_run <= self.args.runs:
            raise ValueError(f"invalid --controls-run {controls_run}: a run of the test (1 to {self.args.runs}) or 0")
        if controls_run and self.args.test == "D0":
            raise ValueError("D0 has no run of controls: its run holds the D0 sequence")
        scenarios = dict(item.split("=") for item in self.args.scenarios.split(",")) if self.args.scenarios else {}
        for run in range(1, self.args.runs + 1):
            for vm in self.vms:
                rng = random.Random(sum_v6.seed_of(self.p, "dummy", self.id, vm, run))
                cycle = scenarios.get(vm, "eshop_low").split(":")
                scenario = cycle[(run - 1) % len(cycle)]
                if scenario not in self.p["scenarios"]:
                    raise ValueError(f"unknown scenario {scenario}")
                if run == controls_run:
                    events, controls = None, self.draw_controls(rng)
                else:
                    events, controls = self.draw_events(rng), []
                out.append({"id": f"{self.id}_{run}_{vm}_{scenario}", "vm": vm, "run": run, "scenario": scenario,
                            "seed": rng.randrange(2**62), "events": events or [], "controls": controls,
                            "length_s": self.args.cycles * self.p["interval_s"]})
        return out

    def collect_command(self, session, base):
        """The collector's command line of one run: --events with its events, --controls with its controls (each
        as the collector takes it, CONTROLS_RUN_RULE), neither for a run with none."""
        vm = session["vm"]
        command = [PYTHON, ROOT / "scripts/collection.py", "--protocol", self.args.protocol, "run",
                   "--role", "diagnostic", "--vm", vm, "--group", f"{self.id}-{vm}", "--scenario", session["scenario"],
                   "--seed", str(session["seed"]), "--collections-dir", base, "--session-id", session["id"],
                   "--campaign-id", self.id, "--cycles", str(self.args.cycles)]
        if session["events"]:
            command += ["--events", json.dumps(session["events"])]
        if session["controls"]:
            command += ["--controls", json.dumps([{k: x[k] for k in collection.DIAGNOSTIC_CONTROL_KEYS}
                                                  for x in session["controls"]])]
        return command

    def capture(self, session):
        """One run of one VM: scripts/collection.py run (root) and beside it the noise executor (the owner)."""
        vm = session["vm"]
        base = self.vm_base(vm)
        out = base / session["id"]
        command = self.collect_command(session, base)
        noise = subprocess.Popen(self.as_owner(
            [PYTHON, "-m", "scripts.sum_v6", "--protocol", self.args.protocol, "run", "--plan", self.dir / "plan_sumu.jsonl",
             "--session", session["id"], "--vm", vm, "--executed", self.dir / f"sum_vykonany_{vm}.jsonl",
             "--origin-file", out / "traffic_before.json", "--origin-wait-s", "3600",
             *(["--host-steps"] if vm == self.vms[0] and self.args.test == "D0" else [])]),
            cwd=ROOT, stdout=(self.dir / f"sum_run_{session['id']}.log").open("x"), stderr=subprocess.STDOUT,
            start_new_session=True)
        self.log("run-start", session=session["id"], vm=vm, scenario=session["scenario"], events=session["events"],
                 controls=session["controls"])
        timeout = self.p["warmup_s"] + self.args.cycles * self.p["interval_s"] + RUN_SLACK_S
        try:
            rc = self.child(command, self.dir / f"run_{session['id']}.log", timeout)
        finally:
            end_executor(noise)  # The executor's steps end with the run; their stops still run.
        self.log("run-end", session=session["id"], vm=vm, rc=rc, noise_rc=noise.returncode)
        return {"session": session["id"], "vm": vm, "dir": str(out), "rc": rc, "noise_rc": noise.returncode}

    def host_executor(self, batch):
        """HOST_RULE: the executor of the H steps of a run (None in D0, or with no session of the host VM)."""
        host_vm = self.p["vms"][0]["name"]  # The planner's host VM (sum_v6.plan_test).
        session = next((s for s in batch if s["vm"] == host_vm), None)
        if self.args.test == "D0" or session is None:
            return None
        origin = self.vm_base(host_vm) / session["id"] / "traffic_before.json"
        return session["id"], subprocess.Popen(self.as_owner(
            [PYTHON, "-m", "scripts.sum_v6", "--protocol", self.args.protocol, "run", "--plan", self.dir / "plan_sumu.jsonl",
             "--session", session["id"], "--vm", host_vm, "--executed", self.dir / "sum_vykonany_h.jsonl",
             "--origin-file", origin, "--origin-wait-s", "3600", "--only-host"]),
            cwd=ROOT, stdout=(self.dir / f"sum_h_{session['id']}.log").open("x"), stderr=subprocess.STDOUT,
            start_new_session=True)

    def vm_base(self, vm):
        """The directory of a VM's sessions, <test>/<vm>; by HDD_RULE a link to RAW_HOME/<test>/<vm>, so the collector's
        guard (collection.dummy_base: a path under data/collections/dummy-*) holds and the bytes land on the HDD."""
        link = self.dir / vm
        if vm not in self.hdd:
            return self.mkdir(link)
        target = self.mkdir(RAW_HOME / self.id / vm)
        if not link.is_symlink():
            self.mkdir(self.dir)
            link.symlink_to(target)
            if os.geteuid() == 0:
                os.lchown(link, self.uid, self.gid)
        return link

    def peers(self, out):
        """Every other session directory of the test (ZBERAC_IO_RULE)."""
        return sorted(d for vm in self.vms for d in self.vm_base(vm).iterdir()
                      if d.is_dir() and (d / "session.json").exists() and d.resolve() != Path(out).resolve())

    def after(self, result):
        """The archiver of a finished run (TEST_RULE): audit, v6 audit, compressed size, raw/; one at a time."""
        with self.archive_lock:
            waited = self.memory_gate()
            if waited:
                result["memory_wait_s"] = waited
            return self._after(result)

    def memory_gate(self, need_kib=None, most_s=7200):
        """Seconds waited until MemAvailable reaches need_kib (the v5 packer's gate, dennik/K.md), at most most_s."""
        start, need_kib = time.time(), need_kib or MEMORY_GATE_KIB
        while time.time() - start < most_s and not self.halt.is_set():
            if mem_available_kib() >= need_kib:
                break
            time.sleep(30)
        return round(time.time() - start)

    def _after(self, result):
        out = Path(result["dir"])
        if not (out / "session.json").exists():
            result["audit"] = "no session"
            return result
        report = out / f"dummy_audit_{stamp()}.json"
        rc = self.child(collection.background_command(self.as_owner(
            [PYTHON, ROOT / "scripts/collection.py", "--protocol", self.args.protocol, "audit", out, "--out", report])),
            self.dir / f"audit_{out.name}.log", max(600, self.args.cycles * 15))
        result.update(audit_rc=rc, audit=str(report) if report.exists() else None)
        if report.exists():
            v6 = out / "audit_v6.json"
            executed = [self.dir / f"sum_vykonany_{vm}.jsonl" for vm in self.vms] + [
                self.dir / "sum_vykonany_host.jsonl", self.dir / "sum_vykonany_h.jsonl"]
            self.child(self.as_owner([PYTHON, "-m", "scripts.audit_v6", "--protocol", self.args.protocol, "classify",
                                      "--session", out, "--audit", report,
                                      *[x for path in executed if path.exists() for x in ("--executed", path)],
                                      *[x for peer in self.peers(out) for x in ("--peer", peer)],
                                      "--v0", self.dir / "v0" / f"v0_{result['vm']}.jsonl", "--out", v6]),
                       self.dir / f"audit_v6_{out.name}.log", 600)
            if v6.exists():
                doc = json.loads(v6.read_text())
                result.update(v6_accepted=doc["accepted"], classes={k: len(doc["classes"][k]) for k in ("A", "B", "C")},
                              unclassified=doc["classes"]["unclassified"], windows=doc["window_counts"])
        raw = out / "raw"
        if raw.is_dir():
            result["cycles"] = cycle_stats(raw, self.p["interval_s"])
            result["raw_bytes"] = sum(f.stat().st_size for f in raw.rglob("*") if f.is_file())
            started = time.time()
            result.update(compressed_bytes=compressed_size(out), compress_s=round(time.time() - started, 1),
                          codec=" ".join(ZSTD))
            moved_start = time.time()
            result["raw"] = self.place_raw(out)
            self.archivator(out, started, moved_start, time.time(), result)
        self.log("after", **result)
        return result

    def archivator(self, out, started, moved_start, end, result):
        """The archiver as a step of layer H in sum_vykonany_host.jsonl (the lead's answer of 2026-12-24T14:22:36Z):
        the compression of raw/ and its move or deletion are the host's real load during the next run."""
        path = self.dir / "sum_vykonany_host.jsonl"
        new = not path.exists()
        for kind, a, b in (("archivator_kompresia", started, moved_start), ("archivator_presun", moved_start, end)):
            sum_v6.record_line(path, {"schema": sum_v6.EXECUTED_SCHEMA, "id": f"{out.name}:{kind}", "session": out.name,
                                      "vm": result["vm"], "layer": "H", "type": kind, "executed": True,
                                      "start_unix": round(a, 3), "end_unix": round(b, 3), "effect": True,
                                      "evidence": {k: result.get(k) for k in ("raw_bytes", "compressed_bytes", "raw")}})
        if new:
            self.own(path)

    def place_raw(self, out):
        mode = self.args.raw
        if mode == "keep":
            return "kept"
        if mode == "delete":
            # The owner's consent of 2026-12-24 (buffer dummy_mazanie, ~/hyptcn3-logs/v6/dokazy/G/): raw/ of a dummy
            # session under data/collections/dummy-v6/ only, after the audit, the features and the compressed size.
            # HDD_RULE: a session written to the HDD lies under RAW_HOME/<test>, where --raw move puts raw/ too.
            roots = (BASE, RAW_HOME / self.id)
            if not any((out / "raw").resolve().is_relative_to(r) and out.resolve().is_relative_to(r) for r in roots):
                raise ValueError(f"refusing to delete raw/ outside {BASE} and {RAW_HOME / self.id}: {out}")
            shutil.rmtree(out / "raw")
            return "deleted (the owner's consent dummy_mazanie, --raw delete)"
        target = self.mkdir(RAW_HOME / self.id / out.parent.name / out.name)
        shutil.move(str(out / "raw"), str(target / "raw"))
        return f"moved to {target / 'raw'}"

    def run(self):
        self.readiness()
        self.mkdir(self.dir)
        self.mkdir(self.dir / "v0")
        self.log("test-start", id=self.id, args=vars(self.args), commit=self.summary["commit"],
                 dirty=self.summary["dirty"])
        self.log("nofile", **self.nofile())
        sessions = self.sessions()
        for s in sessions:
            run_raw_gib(s["scenario"])
        self.write("sessions.json", sessions)
        if self.args.test == "D0":  # D0_RULE of scripts/sum_v6.py: every type once in the first VM's run.
            plan = sum_v6.plan_d0(self.p, sessions[0], sessions[0]["vm"])
        else:
            plan = sum_v6.plan_test(self.p, sessions, sum_v6.parse_scale(self.args.scale))
        sum_v6.write_plan(self.dir / "plan_sumu.jsonl", plan)
        self.own(self.dir / "plan_sumu.jsonl")
        self.log("plan", **plan["header"])
        self.summary["plan"] = plan["header"]
        starts = {}
        for vm in self.vms:
            starts[vm] = self.start_vm(vm)
        self.summary["starts"] = {vm: {"boot_id": s["identity"]["boot_id"]} for vm, s in starts.items()}
        stop = self.dir / "v0" / "STOP"
        background = [subprocess.Popen(self.as_owner(
            [PYTHON, "-m", "scripts.sum_v6", "--protocol", self.args.protocol, "background", "--vm", vm,
             "--out", self.dir / "v0", "--stop-file", stop]), cwd=ROOT, start_new_session=True,
            stdout=(self.dir / f"v0_{vm}.log").open("x"), stderr=subprocess.STDOUT) for vm in self.vms]
        archiver = []
        try:
            for run in range(1, self.args.runs + 1):
                batch = [s for s in sessions if s["run"] == run]
                self.space_gate(archiver, batch)
                results = [None] * len(batch)

                def one(i, s):
                    if self.stagger.get(s["vm"]) and self.halt.wait(self.stagger[s["vm"]]):  # STAGGER_RULE.
                        return
                    results[i] = self.capture(s)
                host = self.host_executor(batch)
                threads = [threading.Thread(target=one, args=(i, s)) for i, s in enumerate(batch)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join()
                if host:
                    self.log("host-noise-end", session=host[0], rc=end_executor(host[1]))
                for result in filter(None, results):
                    self.summary["runs"].append(result)
                    th = threading.Thread(target=self.after, args=(result,))
                    th.start()
                    archiver.append(th)
                for vm, start in starts.items():  # TEST_RULE: one boot per test; a reboot ends it.
                    now = collection.guest_identity(collection.for_vm(self.p, vm))
                    if now["boot_id"] != start["identity"]["boot_id"]:
                        raise ValueError(f"VM {vm} rebooted during the test")
            for th in archiver:
                th.join()
        finally:
            stop.touch()
            self.own(stop)
            for proc in background:
                try:
                    proc.wait(30)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGTERM)
            self.summary["ended"] = utc()
            self.write("summary.json", self.summary)
            self.log("test-end", id=self.id)
        return 0


    def nofile(self):
        """NOFILE_RULE: {need, soft_before, hard, child_soft}. The generator holds a socket per request in flight, at
        most one per user session in progress (max_concurrent); when the guest slows down they pile up (D1 run 3 v6a
        eshop_high, 2026-12-25T02:14Z: 1021 in flight under the soft limit 1024 of a systemd unit, then EMFILE)."""
        need = max(int(prof["max_concurrent"]) for prof in self.p["profiles"].values()) + NOFILE_MARGIN
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < need:
            if hard != resource.RLIM_INFINITY and hard < need:
                raise ValueError(f"the hard limit of open files {hard} is below {need} (NOFILE_RULE)")
            resource.setrlimit(resource.RLIMIT_NOFILE, (need, hard))
        probe = subprocess.run(self.limit_probe(), capture_output=True, text=True)
        if probe.returncode != 0 or not probe.stdout.strip().isdigit():
            raise ValueError(f"the probe of a child's open files failed: rc {probe.returncode}, stdout "
                             f"{probe.stdout[-300:]!r}, stderr {probe.stderr[-600:]!r} (NOFILE_RULE)")
        seen = int(probe.stdout)
        if seen < need:
            raise ValueError(f"a child of the driver gets {seen} open files, NOFILE_RULE needs {need}")
        return {"need": need, "soft_before": soft, "hard": hard, "child_soft": seen}

    def limit_probe(self):
        """NOFILE_RULE: a plain child of the driver, started as the collector is (never through runuser)."""
        return [PYTHON, "-c", "import resource; print(resource.getrlimit(resource.RLIMIT_NOFILE)[0])"]

    def space_gate(self, archiver, batch, poll_s=60, free=None):
        """SPACE_RULE: a run starts only when every disk its VMs write to (the SSD of the test, the HDD of HDD_RULE)
        holds the collector's reserve (min_free_gib) and the raw/ of the run of each VM writing there (RUN_RAW_GIB of
        its scenario); until then it waits for the archiver to delete raw/ of earlier runs (in v5 too the next session
        of a group started after the audit of the one before). With no archiver left to free space it refuses: the run
        would reach the reserve and the collector would stop."""
        free = free or (lambda path: shutil.disk_usage(path).free)
        disks = {}
        for s in batch:
            path = existing(RAW_HOME if s["vm"] in self.hdd else self.dir)
            disk = disks.setdefault(device(path), {"path": path, "need": self.p["min_free_gib"] * 2**30})
            disk["need"] += run_raw_gib(s["scenario"]) * 2**30

        def short():
            return {str(d["path"]): {"free_bytes": free(d["path"]), "need_bytes": d["need"]}
                    for d in disks.values() if free(d["path"]) < d["need"]}
        if not short():
            return 0
        start = time.monotonic()
        self.log("space-wait", disks=short())
        while short():
            if not any(th.is_alive() for th in archiver):
                raise ValueError(f"disks short of the next run and no archiver left to free them: {short()}")
            time.sleep(poll_s)
        waited = round(time.monotonic() - start, 1)
        self.log("space-ok", disks={str(d["path"]): d["need"] for d in disks.values()}, waited_s=waited)
        return waited


# SPACE_RULE: the raw/ of one run (720 cycles) of one VM by scenario, the largest measured in D0 and D1 and ~10 % more:
# eshop_low 23.7 GiB (D1 run 1), corp_low 29.1 GiB (D1 run 3), corp_high 43.7 GiB (D1 run 2). eshop_high has no full
# run in v6 (D1 run 3 stopped, NOFILE_RULE): it takes corp_high's value (an assumption, not a measurement).
RUN_RAW_GIB = {"eshop_low": 26, "corp_low": 32, "corp_high": 48, "eshop_high": 48}
NOFILE_MARGIN = 1024  # NOFILE_RULE: the generator's logs, the collector's files and the libraries beside the sockets.


def run_raw_gib(scenario):
    if scenario not in RUN_RAW_GIB:
        raise ValueError(f"SPACE_RULE has no raw size of scenario {scenario!r}: measure it and add it to RUN_RAW_GIB")
    return RUN_RAW_GIB[scenario]


def end_executor(proc):
    """rc of a noise executor stopped at the end of its run: SIGTERM to its group (its steps' stops still run),
    SIGKILL after STOP_WAIT_S."""
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(STOP_WAIT_S)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    return proc.returncode


def device(path):
    return os.stat(path).st_dev


def existing(path):
    """The path or its nearest parent that exists (the disk a directory to be made will be on)."""
    path = Path(path)
    return next(p for p in (path, *path.parents) if p.exists())


def compressed_size(out):
    """The bytes of <out>/raw as tar | zstd (ZSTD) writes them, counted as they stream, None when either fails.
    Holding the compressed run (~2.5 GB) in memory, as the driver of D0 and D1 did, took the host's RAM."""
    tar = subprocess.Popen(collection.background_command(["tar", "-C", str(out), "-cf", "-", "raw"]),
                           stdout=subprocess.PIPE)
    packed = subprocess.Popen(collection.background_command(ZSTD), stdin=tar.stdout, stdout=subprocess.PIPE)
    tar.stdout.close()
    size = 0
    for chunk in iter(lambda: packed.stdout.read(1 << 20), b""):
        size += len(chunk)
    return size if packed.wait() == 0 and tar.wait() == 0 else None


def parse_vms(text, vms):
    """The VMs of a comma list (HDD_RULE); each must be a VM of the test."""
    names = [x for x in (text or "").split(",") if x]
    if any(name not in vms for name in names) or len(set(names)) != len(names):
        raise ValueError(f"invalid VM list {text!r}: each VM once, out of {', '.join(vms)}")
    return names


def parse_stagger(text, vms):
    """{VM: seconds} of STAGGER_RULE (VM=S,...); every VM of the test, S a positive integer, the first VM never."""
    out = {}
    for item in (text or "").split(","):
        if not item:
            continue
        vm, _, seconds = item.partition("=")
        if vm not in vms or vm == vms[0] or vm in out or not seconds.isdigit() or int(seconds) < 1:
            raise ValueError(f"invalid stagger {item!r}: VM=SECONDS for a VM other than {vms[0]}, once")
        out[vm] = int(seconds)
    return out


def nearest_rank(values, q):
    """The q-quantile by nearest rank (as scripts/soft_rt_check.py and the audit's publication p95)."""
    ordered = sorted(values)
    return ordered[max(0, -(-int(q * 100) * len(ordered) // 100) - 1)] if ordered else None


def cycle_stats(raw, interval_s):
    """Criterion 1 of the design's section 6 from the collector's sidecars (schema vmicollect/1): the cycle time
    (capture.total_ms) of delta and full snapshots (p50, p95, max, the share of the interval its p95 takes), the
    missed deadlines (a cycle of at least the interval, skipped slots), the read errors and the lateness."""
    delta, full, lateness, skipped, read_errors, exceeded = [], [], [], 0, 0, 0
    for path in sorted(Path(raw).glob("*.json")):
        try:
            doc = json.loads(path.read_text())
        except ValueError:
            continue
        if doc.get("schema") != "vmicollect/1":
            continue
        total = doc.get("capture", {}).get("total_ms")
        if type(total) in (int, float):
            (full if doc.get("output", {}).get("full") else delta).append(total)
            exceeded += total >= interval_s * 1000
        late = doc.get("sched", {}).get("lateness_s")
        if type(late) in (int, float):
            lateness.append(late)
        skipped += doc.get("sched", {}).get("skipped_before") or 0
        read_errors += (doc.get("stats", {}).get("read_errors") or 0) + (doc.get("stats", {}).get("filled_zero") or 0)
    both = delta + full
    return {"frames": len(both), "delta_ms": {"p50": nearest_rank(delta, .5), "p95": nearest_rank(delta, .95),
                                              "max": max(delta, default=None)},
            "full_ms": {"p50": nearest_rank(full, .5), "p95": nearest_rank(full, .95), "max": max(full, default=None)},
            "all_p95_ms": nearest_rank(both, .95),
            "p95_share_of_interval": None if not both else round(nearest_rank(both, .95) / (interval_s * 1000), 4),
            "missed_deadlines": exceeded + skipped, "cycles_over_interval": exceeded, "skipped_slots": skipped,
            "read_errors": read_errors, "lateness_s": {"p95": nearest_rank(lateness, .95),
                                                       "max": max(lateness, default=None)}}


MEMORY_GATE_KIB = 3 * 2**20  # 3 GiB MemAvailable before an audit, a compression or a move starts.


def mem_available_kib():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    return 0


STOP_WAIT_S = 400  # The executor's stops (the longest guest command 180 s, twice) after a run ends.


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    r.add_argument("--protocol", type=Path, required=True)
    r.add_argument("--test", required=True, choices=["D0", "D1", "D2", "D1R"])
    r.add_argument("--runs", type=int, default=3)
    r.add_argument("--cycles", type=int, default=720)
    r.add_argument("--vms", default="v6a,v6b")
    r.add_argument("--scenarios", default="v6a=eshop_low:corp_high:eshop_high,v6b=corp_low")
    r.add_argument("--scale", default="")
    r.add_argument("--no-events", action="store_true")
    r.add_argument("--controls-run", type=int, default=0,
                   help="CONTROLS_RUN_RULE: the run (1 to --runs) whose sessions hold controls and no events; 0: none")
    r.add_argument("--stagger", default="", help="VM=SECONDS,...: the VM's capture starts that late in every run "
                                                 "(STAGGER_RULE)")
    r.add_argument("--hdd-output", default="", help="VM,...: the VM's output on the HDD (HDD_RULE)")
    r.add_argument("--raw", choices=["keep", "move", "delete"], default="delete",
                   help="raw/ after the audit, the features and the compressed size; delete by the owner's consent "
                        "dummy_mazanie (2026-12-24), move to the HDD, or keep")
    a = ap.parse_args(argv)
    a.protocol = a.protocol.resolve()
    if a.test == "D0":  # One run, no events: the D0 sequence fills the run.
        a.runs, a.no_events = 1, True
    p = collection.protocol(a.protocol)
    test = Test(a, p)
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda *_: test.halt.set())
    try:
        return test.run()
    except BaseException as error:  # ERROR_RULE.
        test.mkdir(test.dir)
        test.log("test-error", error=f"{type(error).__name__}: {error}", traceback=traceback.format_exc())
        raise


if __name__ == "__main__":
    raise SystemExit(main())
