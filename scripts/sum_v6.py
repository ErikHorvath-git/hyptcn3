"""Protocol v6 noise layers: the seeded plan and its executor (phase G; the lead's design
~/hyptcn3-logs/v6/NAVRH_PROTOKOL_V6_PREVADZKA.sk.md section 3, assignment ZADANIE_G_2026-12-24 section 2.3).

    python -m scripts.sum_v6 plan      --protocol P --sessions SESSIONS.json --out plan_sumu.jsonl [--scale V3=2,H=2]
    python -m scripts.sum_v6 plan-d0   --protocol P --session-id ID --vm V [--length-s 3600] --out plan_sumu.jsonl
    python -m scripts.sum_v6 run       --protocol P --plan plan_sumu.jsonl --session ID --vm V --executed F
                                       (--origin-unix T | --origin-file FILE) [--host-steps | --only-host]
    python -m scripts.sum_v6 step      --protocol P --vm V --type TYPE [--duration-s D] --executed F
    python -m scripts.sum_v6 background --protocol P --vm V --out DIR --stop-file FILE
    python -m scripts.sum_v6 provision --protocol P --vm V

Layers (the design's section 3):
  V0  customer traffic around the profiles of v5: the balancer's health check every health_every_s, the monitoring's
      read of node-exporter's /metrics every metrics_every_s, internet scanners and bots (robots.txt, sitemap, random
      paths answered 404) at a low rate with bursts; every request carries the User-Agent prefix V0_AGENT and is
      logged by the background command; the retries after 5xx of the profile clients are host_traffic.py's
      (--protocol with v6.V0.retry_5xx).
  V1  the guest's background: the timers of Debian 12 on, the kernel held, node-exporter (lab/v6/provision_v6.sh);
      always on, no step of the plan.
  V2  the administrator: ssh_diag (a real ssh login), deploy, nginx_reload, apt_tool, db_migracia; Poisson per_h.
  V3  spontaneous faults, none of the 7 event types of dataset 2: oom_worker, pomaly_dotaz, retry_storm, log_spam,
      plny_disk, vycerpane_spojenia, zaseknuta_uloha; Poisson per_h.
  H   the host beside the VMs: davka_cpu (systemd-run --user with CPUQuota), zaloha_vm (qemu-img read of the
      neighbour's disk under ionice); the archiver is the dummy driver's own compression of finished sessions and the
      neighbour is the second VM collected at the same time (skuska/dummy_v6.py).

PLAN_RULE: the plan of a test is drawn once from the protocol, the sessions (id, vm, length_s, events) and the scale,
from streams seeded as protocol v5 seeds them (seed_of: sha256 of the JSON list [protocol name, v6 seed, purpose,
...]). Per VM, V2 and V3 candidates arrive as a Poisson process of rate per_h x scale; their types come from a deck
(every type once, shuffled, then again) so that the types are balanced; a candidate is kept when it ends inside the
session, lies outside every protected window [start - exclusion_s[0], end + exclusion_s[1]] of the session's events
and controls, and starts at least min_gap_s after the end of the VM's previous kept V2/V3 step; a dropped candidate
is listed with its reason. H steps are the host's: davka_cpu a Poisson process, zaloha_vm every every_s with a jitter;
they ignore the windows (the design restricts V2 and V3 only) and run in the sessions of the first VM of the protocol.
The same protocol, sessions and scale give the same plan, byte for byte (tests: scripts/tests/test_sum_v6.py).

EXEC_RULE: the executor starts a step at origin + t_s (origin: the session's measurement start, the mtime of its
traffic_before.json, which scripts/collection.py writes right before it switches the traffic to the measure phase),
runs the step's start, waits until origin + t_s + duration_s and runs its stop, which always runs, also after a failed
start or an interrupt. Every step leaves one line in sum_vykonany.jsonl: planned and real start and end (UTC unix),
the return codes and the evidence of effect, which the step reads from the guest or the host (EFFECT_RULE: a step
counts as executed with effect only when its own check of effect passed). Guest commands go through the
qemu-guest-agent (scripts/labctl.py exec) or, for ssh_diag, through a real ssh login; host commands run under
systemd-run --user (the delegated controllers cpu, memory and pids; io is not delegated, hence ionice).
"""
import argparse
import hashlib
import json
import os
import random
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "hyptcn3/noise-plan-v6/1"
EXECUTED_SCHEMA = "hyptcn3/noise-executed-v6/1"
LAYERS = ("V2", "V3", "H")
# The step types of each planned layer, with where they run (the design's section 3).
TYPES = {"V2": ("ssh_diag", "deploy", "nginx_reload", "apt_tool", "db_migracia"),
         "V3": ("oom_worker", "pomaly_dotaz", "retry_storm", "log_spam", "plny_disk", "vycerpane_spojenia",
                "zaseknuta_uloha"),
         "H": ("davka_cpu", "zaloha_vm")}
# D0 only (the design's section 6): the daily timers of layer V1 started once by hand, each its own step.
V1_TIMERS = ("apt-daily", "apt-daily-upgrade", "logrotate", "man-db", "fstrim", "e2scrub_all")
D0_GAP_S = 60  # Between two guest steps of the D0 sequence.
D0_FIRST_S = 120  # The first step of D0 after the measurement start.
HOST_TYPES = ("retry_storm", "davka_cpu", "zaloha_vm")  # Run on the host; every other type runs in the guest.
WINDOWED = ("V2", "V3")  # The layers the protected windows and min_gap_s bind.
V0_AGENT = "hyptcn-v6-"  # User-Agent prefix of every V0/V3 request of this module (hyptcn-v6-<kind>/1).
DEPLOYABLE = ("catalog", "docs")  # lab/v6/provision_v6.sh DEPLOYABLE.
RELEASES = "/srv/hyptcn-releases"
TOOLS = ("htop", "strace", "jq")
GUEST_DB = "sudo -u postgres psql -X -q -At -d hyptcn_lab"
STEP_TIMEOUT_S = 180  # The longest a start, stop or check command may take.
LABCTL = [sys.executable, str(ROOT / "scripts/labctl.py")]


def utc(unix=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if unix is None else unix))


def seed_of(p, *parts):
    """The seed of a stream: sha256 of the JSON list [protocol name, v6 seed, *parts], the first 16 hex digits."""
    text = json.dumps([p["name"], p["v6"]["seed"], *parts])
    return int(hashlib.sha256(text.encode()).hexdigest()[:16], 16)


def _range(value):
    return type(value) is list and len(value) == 2 and all(type(x) in (int, float) for x in value) \
        and 0 <= value[0] <= value[1]


def v6_problems(p):
    """Every reason the v6 section of protocol p cannot drive the noise layers; [] when it can."""
    v = p.get("v6") if type(p) is dict else None
    if type(v) is not dict:
        return ["protocol has no v6 section"]
    out = []
    if type(v.get("seed")) is not int:
        out.append("v6.seed is not an integer")
    if not _range(v.get("exclusion_s")):
        out.append("v6.exclusion_s is not [before, after]")
    if type(v.get("min_gap_s")) not in (int, float) or v.get("min_gap_s") < 0:
        out.append("v6.min_gap_s is not a non-negative number")
    vms = v.get("vms")
    names = [row.get("name") for row in p.get("vms", [])] if type(p.get("vms")) is list else []
    if type(vms) is not dict or sorted(vms) != sorted(names):
        out.append("v6.vms does not name every VM of the protocol")
    else:
        for name, row in vms.items():
            if type(row) is not dict or not all(type(row.get(k)) is int for k in ("ssh_port", "metrics_port")):
                out.append(f"v6.vms.{name} lacks ssh_port or metrics_port")
    for layer in LAYERS:
        section = v.get(layer)
        if type(section) is not dict:
            out.append(f"v6.{layer} is missing")
            continue
        types = section.get("types")
        if type(types) is not dict or sorted(types) != sorted(TYPES[layer]):
            out.append(f"v6.{layer}.types are not exactly {', '.join(TYPES[layer])}")
            continue
        for name, row in types.items():
            if type(row) is not dict or not _range(row.get("duration_s")):
                out.append(f"v6.{layer}.types.{name}.duration_s is not [low, high]")
        if layer in WINDOWED and (type(section.get("per_h")) not in (int, float) or section["per_h"] < 0):
            out.append(f"v6.{layer}.per_h is not a non-negative number")
    h = v.get("H", {}).get("types", {}) if type(v.get("H")) is dict else {}
    if type(h.get("davka_cpu")) is dict:
        if type(h["davka_cpu"].get("per_h")) not in (int, float) or not _range(h["davka_cpu"].get("cpu_quota_pct")):
            out.append("v6.H.types.davka_cpu lacks per_h or cpu_quota_pct")
    if type(h.get("zaloha_vm")) is dict:
        if not all(type(h["zaloha_vm"].get(k)) in (int, float) for k in ("every_s", "jitter_s", "rate_mb_s")):
            out.append("v6.H.types.zaloha_vm lacks every_s, jitter_s or rate_mb_s")
    io = v.get("audit", {}).get("zberac_io") if type(v.get("audit")) is dict else None
    if type(io) is not dict or not all(type(io.get(k)) in (int, float) and io[k] >= 0
                                       for k in ("util_pct", "before_s", "after_s", "min_s")):
        out.append("v6.audit.zberac_io lacks util_pct, before_s, after_s or min_s")
    v0 = v.get("V0")
    if type(v0) is not dict or not all(type(v0.get(k)) in (int, float) for k in ("health_every_s", "metrics_every_s")):
        out.append("v6.V0 lacks health_every_s or metrics_every_s")
    elif type(v0.get("bots")) is not dict or type(v0.get("retry_5xx")) is not dict:
        out.append("v6.V0 lacks bots or retry_5xx")
    elif not (type(v0["retry_5xx"].get("max")) is int and 0 <= v0["retry_5xx"]["max"] <= 3
              and type(v0["retry_5xx"].get("backoff_s")) is list and len(v0["retry_5xx"]["backoff_s"]) >= v0["retry_5xx"]["max"]
              and all(type(x) in (int, float) and .5 <= x <= 2 for x in v0["retry_5xx"]["backoff_s"])):
        out.append("v6.V0.retry_5xx needs max 0..3 and a back-off in [0.5, 2] s per retry (RETRY_RULE)")
    return out


def parse_scale(text):
    """{layer: factor} of --scale "V3=2,H=2" (D2); every layer absent is 1."""
    out = {}
    for item in filter(None, (text or "").split(",")):
        layer, _, factor = item.partition("=")
        if layer not in LAYERS or not re.fullmatch(r"[0-9]+(\.[0-9]+)?", factor):
            raise ValueError(f"invalid scale item {item!r}: LAYER=FACTOR with LAYER one of {', '.join(LAYERS)}")
        out[layer] = float(factor)
    return out


def protected(session, exclusion):
    """The protected windows [start - before, end + after] of a session's events and controls (session seconds)."""
    before, after = exclusion
    return [(float(item["start_s"]) - before, float(item["start_s"]) + float(item["duration_s"]) + after)
            for key in ("events", "controls") for item in session.get(key) or []]


def overlaps(start, end, windows):
    return next(((a, b) for a, b in windows if start < b and end > a), None)


class Deck:
    """Every type once in a seeded shuffle, then again: balanced types over a test."""

    def __init__(self, types, rng):
        self.types, self.rng, self.cards = list(types), rng, []

    def draw(self):
        if not self.cards:
            self.cards = self.types[:]
            self.rng.shuffle(self.cards)
        return self.cards.pop()


def plan_test(p, sessions, scale=None):
    """The plan of a test (PLAN_RULE): {"header", "steps", "dropped"}. sessions: [{id, vm, length_s, events,
    controls}] in the order they run; scale: {layer: factor}."""
    problems = v6_problems(p)
    if problems:
        raise ValueError("; ".join(problems))
    v, scale = p["v6"], dict(scale or {})
    host_vm = p["vms"][0]["name"]
    steps, dropped = [], []
    decks = {(vm, layer): Deck(TYPES[layer], random.Random(seed_of(p, "deck", vm, layer)))
             for vm in v["vms"] for layer in LAYERS}
    for index, session in enumerate(sessions):
        vm, length = session["vm"], float(session["length_s"])
        if vm not in v["vms"]:
            raise ValueError(f"session {session['id']} names VM {vm}, which the protocol does not list")
        windows = protected(session, v["exclusion_s"])
        candidates = []
        layers = list(WINDOWED) + (["H"] if vm == host_vm else [])
        for layer in layers:
            rng = random.Random(seed_of(p, "arrivals", session["id"], layer))
            if layer == "H":
                candidates += host_candidates(v["H"]["types"], rng, length, scale.get("H", 1.0), decks[(vm, "H")])
                continue
            rate = v[layer]["per_h"] * scale.get(layer, 1.0) / 3600
            t = 0.0
            while rate > 0:
                t += rng.expovariate(rate)
                if t >= length:
                    break
                kind = decks[(vm, layer)].draw()
                low, high = v[layer]["types"][kind]["duration_s"]
                candidates.append({"layer": layer, "type": kind, "t_s": round(t, 3),
                                   "duration_s": round(rng.uniform(low, high), 3)})
        last_end = None
        for c in sorted(candidates, key=lambda c: (c["t_s"], c["layer"], c["type"])):
            start, end = c["t_s"], c["t_s"] + c["duration_s"]
            reason = None
            if end > length:
                reason = "ends after the session"
            elif c["layer"] in WINDOWED:
                hit = overlaps(start, end, windows)
                if hit:
                    reason = f"in the protected window [{hit[0]:.0f}, {hit[1]:.0f}] s"
                elif last_end is not None and start - last_end < v["min_gap_s"]:
                    reason = f"{start - last_end:.0f} s after the previous V2/V3 step, under min_gap_s"
            row = dict(c, session=session["id"], vm=vm, session_index=index)
            if reason:
                dropped.append(dict(row, reason=reason))
                continue
            if c["layer"] in WINDOWED:
                last_end = end
            row["id"] = f"{session['id']}:{len([s for s in steps if s['session'] == session['id']]):02d}"
            row["params"] = step_params(p, row, random.Random(seed_of(p, "params", row["id"])))
            steps.append(row)
    header = {"schema": SCHEMA, "protocol": p["name"], "v6_seed": v["seed"], "scale": scale,
              "sessions": [{k: s.get(k) for k in ("id", "vm", "length_s")} for s in sessions],
              "exclusion_s": v["exclusion_s"], "min_gap_s": v["min_gap_s"],
              "counts": {layer: sum(s["layer"] == layer for s in steps) for layer in LAYERS},
              "dropped": len(dropped)}
    return {"header": header, "steps": steps, "dropped": dropped}


def plan_d0(p, session, vm):
    """D0_RULE: every type once in one session of `vm`, the V1 timers first, then V2 and V3 in their order, each with
    the low end of its duration range and D0_GAP_S after the one before; the H steps run beside the timers (host
    side, from D0_FIRST_S, one after the other). A step that would end after the session is refused (ValueError)."""
    v, length = p["v6"], float(session["length_s"])
    steps, t = [], D0_FIRST_S
    for unit in V1_TIMERS:
        steps.append({"layer": "V1", "type": "v1_timer", "t_s": t, "duration_s": 60.0, "params": {"unit": unit}})
        t += 60 + D0_GAP_S
    for layer in ("V2", "V3"):
        for kind in TYPES[layer]:
            duration = float(v[layer]["types"][kind]["duration_s"][0])
            steps.append({"layer": layer, "type": kind, "t_s": t, "duration_s": duration})
            t += duration + D0_GAP_S
    h = D0_FIRST_S
    for kind in TYPES["H"]:
        duration = float(v["H"]["types"][kind]["duration_s"][0])
        steps.append({"layer": "H", "type": kind, "t_s": h, "duration_s": duration})
        h += duration + 10
    out = []
    for i, step in enumerate(sorted(steps, key=lambda x: (x["t_s"], x["layer"]))):
        if step["t_s"] + step["duration_s"] > length:
            raise ValueError(f"D0 step {step['type']} ends at {step['t_s'] + step['duration_s']:.0f} s, after the "
                             f"session of {length:.0f} s")
        row = dict(step, session=session["id"], vm=vm, session_index=0, id=f"{session['id']}:{i:02d}")
        row.setdefault("params", step_params(p, row, random.Random(seed_of(p, "params", row["id"]))))
        out.append(row)
    header = {"schema": SCHEMA, "protocol": p["name"], "v6_seed": v["seed"], "rule": "D0_RULE", "scale": {},
              "sessions": [{k: session.get(k) for k in ("id", "vm", "length_s")}],
              "counts": {layer: sum(s["layer"] == layer for s in out) for layer in ("V1", *LAYERS)}, "dropped": 0}
    return {"header": header, "steps": out, "dropped": []}


def host_candidates(types, rng, length, factor, deck):
    """H candidates of one session (the design's H): davka_cpu Poisson per_h x factor, zaloha_vm every every_s/factor
    from a uniform offset, each with the jitter."""
    out = []
    cpu = types["davka_cpu"]
    rate, t = cpu["per_h"] * factor / 3600, 0.0
    while rate > 0:
        t += rng.expovariate(rate)
        if t >= length:
            break
        low, high = cpu["duration_s"]
        out.append({"layer": "H", "type": "davka_cpu", "t_s": round(t, 3), "duration_s": round(rng.uniform(low, high), 3)})
    backup = types["zaloha_vm"]
    every = backup["every_s"] / max(factor, 1e-9)
    t = rng.uniform(0, min(every, length))
    while t < length:
        low, high = backup["duration_s"]
        out.append({"layer": "H", "type": "zaloha_vm", "t_s": round(t, 3), "duration_s": round(rng.uniform(low, high), 3)})
        t += every + rng.uniform(-backup["jitter_s"], backup["jitter_s"])
    del deck  # The two host types are drawn by their own rule, not from the deck.
    return out


def step_params(p, row, rng):
    """The seeded parameters of a step, fixed in the plan (the executor draws nothing)."""
    kind, v = row["type"], p["v6"]
    if kind == "ssh_diag":
        return {"commands": rng.sample(SSH_DIAG, 3), "tail_s": round(min(row["duration_s"] - 10, rng.uniform(60, 300)), 1)}
    if kind == "deploy":
        return {"service": rng.choice(DEPLOYABLE)}
    if kind == "apt_tool":
        return {"package": rng.choice(TOOLS)}
    if kind == "db_migracia":
        return {"action": rng.choice(["create_index", "analyze", "create_index", "drop_index"])}
    if kind == "pomaly_dotaz":
        return {"workers": rng.randint(2, 4)}
    if kind == "retry_storm":
        return {"rps": rng.randint(40, 80), "retries": 3}
    if kind == "plny_disk":
        return {"fill_pct": 90}
    if kind == "vycerpane_spojenia":
        return {"connections": 95}
    if kind == "davka_cpu":
        low, high = v["H"]["types"]["davka_cpu"]["cpu_quota_pct"]
        return {"cpu_quota_pct": rng.randint(int(low), int(high))}
    if kind == "zaloha_vm":
        others = [r["name"] for r in p["vms"] if r["name"] != row["vm"]]
        return {"source_vm": others[0] if others else row["vm"], "rate_mb_s": v["H"]["types"]["zaloha_vm"]["rate_mb_s"]}
    return {}


SSH_DIAG = ["systemctl status --no-pager 'hyptcn-lab@*' | head -40", "journalctl -n 50 --no-pager", "df -h",
            "top -bn1 | head -25", f"{GUEST_DB} -c 'SELECT count(*) FROM orders'", "free -m", "uptime",
            "ss -s", "ls -la /var/log/hyptcn-lab"]


def write_plan(path, plan):
    """plan_sumu.jsonl: the header, then one line per step, then one line per dropped candidate; never overwritten."""
    with Path(path).open("x") as out:
        out.write(json.dumps({"kind": "header", **plan["header"]}, sort_keys=True) + "\n")
        for row in plan["steps"]:
            out.write(json.dumps({"kind": "step", **row}, sort_keys=True) + "\n")
        for row in plan["dropped"]:
            out.write(json.dumps({"kind": "dropped", **row}, sort_keys=True) + "\n")


def read_plan(path):
    rows = [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    if not rows or rows[0].get("kind") != "header" or rows[0].get("schema") != SCHEMA:
        raise ValueError(f"{path} is no noise plan of schema {SCHEMA}")
    return {"header": rows[0], "steps": [r for r in rows if r.get("kind") == "step"],
            "dropped": [r for r in rows if r.get("kind") == "dropped"]}


# ---------------------------------------------------------------------------------------------------------------
# Execution.

def vm_row(p, vm):
    row = next((r for r in p["vms"] if r["name"] == vm), None)
    if row is None:
        raise ValueError(f"VM {vm} is not in the protocol")
    return dict(row, **p["v6"]["vms"][vm])


class Target:
    """The guest and host side of one VM: guest commands through labctl exec (qemu-guest-agent), ssh, HTTP."""

    def __init__(self, p, vm, runner=subprocess.run):
        self.p, self.vm, self.row, self.runner = p, vm, vm_row(p, vm), runner

    def host(self, argv, timeout=STEP_TIMEOUT_S, **kw):
        done = self.runner(argv, capture_output=True, text=True, timeout=timeout, **kw)
        return done.returncode, (done.stdout or "")[-4000:], (done.stderr or "")[-2000:]

    def guest(self, command, timeout=STEP_TIMEOUT_S):
        """(rc, stdout, stderr) of a root shell command in the guest through the guest agent."""
        argv = LABCTL + ["exec", "--domain", self.row["domain"], "--vm", self.vm, "--port", str(self.row["port"]),
                         "--guest-command", command]
        try:
            return self.host(argv, timeout=timeout + 30)
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"

    def ssh(self, command, timeout=STEP_TIMEOUT_S):
        key = Path(os.path.expanduser(self.p["v6"]["ssh_key"]))
        argv = ["ssh", "-i", str(key), "-p", str(self.row["ssh_port"]), "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={key}.known_hosts",
                "-o", "ConnectTimeout=15", "root@127.0.0.1", command]
        try:
            return self.host(argv, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"

    def url(self, path, port=None):
        return f"http://127.0.0.1:{port or self.row['port']}{path}"


def guest_unit(step):
    """The name of the transient guest unit of a step."""
    return "hyptcn-v6-" + re.sub(r"[^a-zA-Z0-9]", "-", step["id"])[-60:]


def host_unit(step):
    return "hyptcn-v6-host-" + re.sub(r"[^a-zA-Z0-9]", "-", step["id"])[-50:]


def _ok(rc):
    return rc == 0


class Steps:
    """start(step) and stop(step) of every type: (rc, evidence dict, effect bool). EFFECT_RULE: effect is the step's
    own check that it changed what it says it changes."""

    def __init__(self, target):
        self.t = target

    # -- V1 (D0 only) --------------------------------------------------------------------------------------------
    def v1_timer_start(self, s):
        unit = s["params"]["unit"]
        rc, out, err = self.t.guest(f"systemctl show -p InvocationID {unit}.service; "
                                    f"systemctl start --no-block {unit}.service; sleep 2; "
                                    f"systemctl show -p ActiveState {unit}.service")
        ev = dict(line.split("=", 1) for line in out.split() if "=" in line)
        ev.update(unit=unit, stderr=err[-300:])
        s["_invocation"] = ev.get("InvocationID")  # The run before this step; the stop asks for another one.
        return rc, ev, rc == 0

    def v1_timer_stop(self, s):
        unit = s["params"]["unit"]
        # A oneshot unit may still run (apt-daily-upgrade installs updates): wait at most 90 s (labctl exec allows a
        # guest command 120 s); a run still active then has started, which is the step's effect, and counts.
        rc, out, _ = self.t.guest(f"for i in $(seq 1 90); do [ \"$(systemctl show -p ActiveState --value "
                                  f"{unit}.service)\" = activating ] || break; sleep 1; done; systemctl show "
                                  f"-p InvocationID -p ActiveState -p Result -p ExecMainStatus {unit}.service")
        ev = dict(line.split("=", 1) for line in out.split() if "=" in line)
        started = s.get("_invocation") != ev.get("InvocationID") and bool(ev.get("InvocationID"))
        done = ev.get("Result") == "success" and ev.get("ExecMainStatus") == "0"
        running = ev.get("ActiveState") in ("activating", "active")
        return rc, ev, rc == 0 and started and (done or running)

    # -- V2 ------------------------------------------------------------------------------------------------------
    def ssh_diag_start(self, s):
        script = "; ".join(f"echo {shlex.quote('### ' + c)}; {c}" for c in s["params"]["commands"])
        rc, out, err = self.t.ssh(script, timeout=120)
        tail = s["params"]["tail_s"]
        rc2, out2, _ = self.t.ssh(f"timeout {tail:.0f} tail -f /var/log/hyptcn-lab/nginx-access.jsonl | wc -l",
                                  timeout=tail + 60)
        lines = int(out2.strip() or 0) if out2.strip().isdigit() else None
        effect = rc == 0 and rc2 in (0, 124) and "###" in out
        return (rc or (0 if rc2 in (0, 124) else rc2)), {"diag_bytes": len(out), "diag_err": err[-300:],
                                                          "tail_s": tail, "tail_lines": lines}, effect

    def ssh_diag_stop(self, s):
        rc, out, _ = self.t.guest("journalctl -u ssh --since '-15 min' --no-pager | grep -c 'Accepted publickey' || true")
        n = int(out.strip() or 0) if out.strip().isdigit() else 0
        return rc, {"sshd_accepted_15min": n}, n > 0

    def deploy_start(self, s):
        service = s["params"]["service"]
        base = f"{RELEASES}/{service}"
        script = (f"set -e; cur=$(readlink {base}/current); last=$(ls {base} | grep -E '^[0-9]+$' | sort -n | tail -1);"
                  f" new=$((last + 1)); build=$([ $((new % 2)) = 1 ] && echo B || echo A);"
                  f" cp -a {base}/0 {base}/$new; echo \"# hyptcn3 v6 release $new of {service} (build $build)\""
                  f" > {base}/$new/RELEASE;"
                  f" [ $build = B ] && echo '# hyptcn3 v6 build B' >> {base}/$new/services.py;"
                  f" pid0=$(systemctl show -p MainPID --value hyptcn-lab@{service});"
                  f" ln -sfn $new {base}/current.tmp && mv -T {base}/current.tmp {base}/current;"
                  f" systemctl restart hyptcn-lab@{service}; sleep 3;"
                  f" pid1=$(systemctl show -p MainPID --value hyptcn-lab@{service});"
                  f" echo \"$cur $new $build $pid0 $pid1 $(systemctl is-active hyptcn-lab@{service})\"")
        rc, out, err = self.t.guest(script)
        parts = out.split()
        ev = dict(zip(("from", "to", "build", "pid_before", "pid_after", "state"), parts[-6:])) if len(parts) >= 6 else {}
        ev["stderr"] = err[-300:]
        return rc, ev, rc == 0 and ev.get("pid_before") != ev.get("pid_after") and ev.get("state") == "active"

    def deploy_stop(self, s):
        service = s["params"]["service"]
        rc, out, _ = self.t.guest(f"readlink {RELEASES}/{service}/current; systemctl is-active hyptcn-lab@{service}; "
                                  f"curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8080/healthz")
        lines = out.split()
        return rc, {"current": lines[0] if lines else None, "health": lines[-1] if lines else None}, \
            bool(lines) and lines[-1] == "200"

    def nginx_reload_start(self, s):
        script = ("w0=$(pgrep -d, -f 'nginx: worker'); nginx -t 2>&1 | tail -1 && nginx -s reload; sleep 2; "
                  "w1=$(pgrep -d, -f 'nginx: worker'); echo \"$w0 $w1\"")
        rc, out, err = self.t.guest(script)
        last = out.strip().splitlines()[-1].split() if out.strip() else []
        ev = {"workers_before": last[0] if last else None, "workers_after": last[1] if len(last) > 1 else None,
              "test": out.strip().splitlines()[0] if out.strip() else err[-200:]}
        return rc, ev, rc == 0 and ev["workers_before"] != ev["workers_after"]

    def nginx_reload_stop(self, s):
        rc, out, _ = self.t.guest("systemctl is-active nginx")
        return rc, {"nginx": out.strip()}, out.strip() == "active"

    def apt_tool_start(self, s):
        pkg = s["params"]["package"]
        rc, out, err = self.t.guest(f"export DEBIAN_FRONTEND=noninteractive; dpkg -s {pkg} >/dev/null 2>&1 && echo was;"
                                    f" apt-get install -y -q {pkg} >/tmp/hyptcn-v6-apt.log 2>&1; r=$?;"
                                    f" dpkg -s {pkg} | grep -m1 '^Status'; exit $r", timeout=STEP_TIMEOUT_S)
        return rc, {"package": pkg, "status": out.strip()[-120:], "stderr": err[-300:]}, \
            rc == 0 and "install ok installed" in out and "was" not in out.split()

    def apt_tool_stop(self, s):
        pkg = s["params"]["package"]
        rc, out, err = self.t.guest(f"export DEBIAN_FRONTEND=noninteractive; apt-get purge -y -q {pkg} "
                                    f">>/tmp/hyptcn-v6-apt.log 2>&1; apt-get autoremove -y -q >/dev/null 2>&1;"
                                    f" dpkg -s {pkg} >/dev/null 2>&1 && echo still || echo gone")
        return rc, {"after": out.strip()}, out.strip().endswith("gone")

    def db_migracia_start(self, s):
        action = s["params"]["action"]
        index = "hyptcn_v6_customers_email"
        sql = {"create_index": f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {index} ON customers(email)",
               "drop_index": f"DROP INDEX CONCURRENTLY IF EXISTS {index}",
               "analyze": "ANALYZE VERBOSE order_items"}[action]
        check = {"create_index": f"SELECT count(*) FROM pg_indexes WHERE indexname = '{index}'",
                 "drop_index": f"SELECT 1 - count(*) FROM pg_indexes WHERE indexname = '{index}'",
                 "analyze": "SELECT (now() - last_analyze < interval '10 min')::int FROM pg_stat_user_tables "
                            "WHERE relname = 'order_items'"}[action]
        rc, out, err = self.t.guest(f"{GUEST_DB} -c {shlex.quote(sql)} 2>&1 | tail -2; {GUEST_DB} -c {shlex.quote(check)}")
        value = out.strip().splitlines()[-1] if out.strip() else ""
        return rc, {"action": action, "check": value, "out": out.strip()[-200:]}, rc == 0 and value == "1"

    def db_migracia_stop(self, s):
        return 0, {}, True

    # -- V3 ------------------------------------------------------------------------------------------------------
    def oom_worker_start(self, s):
        # A leaking process joins the worker's cgroup (moved from the agent's shell: a write from inside a transient
        # unit is refused with EINVAL); MemoryMax of lab/v6/provision_v6.sh ends it in an OOM kill, OOMPolicy=stop
        # stops the unit and Restart=on-failure starts the worker again.
        leak = ("import time; time.sleep(1); b=[]\n"
                "while True:\n b.append(bytearray(8*1024*1024)); time.sleep(0.05)")
        pidfile = f"/run/{guest_unit(s)}.pid"
        script = (f"n0=$(systemctl show -p NRestarts --value hyptcn-lab@worker); "
                  f"cg=/sys/fs/cgroup$(systemctl show -p ControlGroup --value hyptcn-lab@worker); "
                  f"setsid python3 -c {shlex.quote(leak)} </dev/null >/dev/null 2>&1 & p=$!; "
                  f"echo $p > \"$cg/cgroup.procs\" && echo $p > {pidfile}; echo $n0 $p")
        rc, out, err = self.t.guest(script)
        parts = out.split()
        return rc, {"restarts_before": parts[0] if parts else None, "leak_pid": parts[-1] if len(parts) > 1 else None,
                    "stderr": err[-300:]}, rc == 0 and len(parts) == 2

    def oom_worker_stop(self, s):
        pidfile = f"/run/{guest_unit(s)}.pid"
        rc, out, _ = self.t.guest(f"[ -f {pidfile} ] && kill $(cat {pidfile}) 2>/dev/null; rm -f {pidfile}; sleep 1; "
                                  f"echo $(systemctl show -p NRestarts --value hyptcn-lab@worker) "
                                  f"$(systemctl is-active hyptcn-lab@worker) "
                                  f"$(journalctl -k --since '-15 min' --no-pager | grep -c 'oom-kill' || true)")
        parts = out.split()
        ev = dict(zip(("restarts_after", "state", "oom_kills_15min"), parts))
        return rc, ev, len(parts) == 3 and parts[2].isdigit() and int(parts[2]) > 0 and parts[1] == "active"

    def pomaly_dotaz_start(self, s):
        unit = guest_unit(s)
        # Queries no index can serve (a function over a join of products and customers, ~10^7 rows), in a loop; the
        # seeded level keeps orders empty, so the product and customer tables carry the scan.
        sql = ("SELECT count(*) FROM products p CROSS JOIN customers c "
               "WHERE md5(p.name || c.email) LIKE '%ab%'")
        loop = f"while true; do {GUEST_DB} -c {shlex.quote(sql)} >/dev/null; done"
        rc, out, err = self.t.guest(" ; ".join(
            f"systemd-run --unit {unit}-{i} --collect -p Type=exec bash -c {shlex.quote(loop)} >/dev/null"
            for i in range(s["params"]["workers"])) + "; sleep 5; "
            f"{GUEST_DB} -c \"SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%md5(p.name%' "
            f"AND state = 'active' AND pid <> pg_backend_pid()\"")
        n = out.strip().splitlines()[-1] if out.strip() else "0"
        return rc, {"active_slow_queries": n, "stderr": err[-300:]}, rc == 0 and n.isdigit() and int(n) > 0

    def pomaly_dotaz_stop(self, s):
        unit = guest_unit(s)
        rc, out, _ = self.t.guest(f"systemctl stop '{unit}-*' 2>/dev/null; sleep 1; systemctl list-units --plain "
                                  f"--no-legend '{unit}-*' | wc -l")
        return rc, {"left": out.strip()}, out.strip() == "0"

    def retry_storm_start(self, s):
        self._storm = StormThread(self.t, s["params"]["rps"], s["params"]["retries"], s["duration_s"])
        self._storm.start()
        return 0, {"rps": s["params"]["rps"]}, True

    def retry_storm_stop(self, s):
        storm = getattr(self, "_storm", None)
        if storm is None:
            return 1, {"error": "no storm started"}, False
        storm.halt.set()
        storm.join(30)
        return 0, storm.counts, storm.counts.get("sent", 0) > 0

    def log_spam_start(self, s):
        unit = guest_unit(s)
        spam = ("i=0; while true; do i=$((i+1)); echo \"$(date -Is) DEBUG worker queue poll i=$i "
                "payload=$(head -c 96 /dev/urandom | base64 -w0)\" | tee -a /var/log/hyptcn-v6/app-debug.log "
                "| systemd-cat -t hyptcn-v6-debug; done")
        rc, _, err = self.t.guest(f"mkdir -p /var/log/hyptcn-v6; systemd-run --unit {unit} --collect -p Type=exec "
                                  f"bash -c {shlex.quote(spam)} >/dev/null; sleep 5; "
                                  f"stat -c %s /var/log/hyptcn-v6/app-debug.log")
        return rc, {"stderr": err[-300:]}, rc == 0

    def log_spam_stop(self, s):
        unit = guest_unit(s)
        rc, out, _ = self.t.guest(f"systemctl stop {unit} 2>/dev/null; s0=$(stat -c %s /var/log/hyptcn-v6/app-debug.log);"
                                  f" logrotate -f /etc/logrotate.d/hyptcn-v6; "
                                  f"echo $s0 $(stat -c %s /var/log/hyptcn-v6/app-debug.log 2>/dev/null || echo 0)")
        parts = out.split()
        ev = dict(zip(("bytes_before_rotate", "bytes_after_rotate"), parts))
        return rc, ev, len(parts) == 2 and int(parts[0]) > 1_000_000 and int(parts[1]) < int(parts[0])

    def plny_disk_start(self, s):
        pct = s["params"]["fill_pct"]
        # df's percentage is used / (used + available): the root's reserved blocks are not available.
        script = (f"set -e; read used avail <<< $(df -B1 --output=used,avail / | tail -1); "
                  f"need=$(( (used + avail) * {pct} / 100 - used )); [ $need -gt 0 ] || need=0; "
                  f"fallocate -l $need /var/tmp/hyptcn-v6-plny; sync; df --output=pcent / | tail -1")
        rc, out, err = self.t.guest(script)
        value = out.strip().rstrip("%").strip()
        return rc, {"use_pct": value, "stderr": err[-300:]}, rc == 0 and value.isdigit() and int(value) >= pct - 2

    def plny_disk_stop(self, s):
        rc, out, _ = self.t.guest("rm -f /var/tmp/hyptcn-v6-plny; sync; fstrim -v / 2>/dev/null | tail -1; "
                                  "df --output=pcent / | tail -1")
        value = out.strip().splitlines()[-1].rstrip("%").strip() if out.strip() else ""
        return rc, {"use_pct_after": value}, value.isdigit() and int(value) < s["params"]["fill_pct"] - 5

    def vycerpane_spojenia_start(self, s):
        unit = guest_unit(s)
        n = s["params"]["connections"]
        # A connection leak of the application's role (hyptcnlab, peer authentication): the superuser keeps
        # superuser_reserved_connections, so the administrator and the checks still get in.
        hold = ("import psycopg2, time, sys\nc=[]\n"
                f"for i in range({n}):\n"
                " try: c.append(psycopg2.connect(dbname='hyptcn_lab', user='hyptcnlab'))\n"
                " except Exception as e: print('refused', i, str(e).strip().splitlines()[-1], flush=True); break\n"
                "print('held', len(c), flush=True)\ntime.sleep(3600)")
        rc, out, err = self.t.guest(f"systemd-run --unit {unit} --collect -p Type=exec -p User=hyptcnlab "
                                    f"python3 -c {shlex.quote(hold)} >/dev/null; sleep 8; "
                                    f"journalctl -u {unit} --no-pager -o cat | grep -E '^(held|refused)' | tail -2; "
                                    f"{GUEST_DB} -c \"SELECT count(*) FROM pg_stat_activity WHERE usename = "
                                    f"'hyptcnlab'\" 2>&1 | tail -1")
        lines = out.strip().splitlines()
        held = next((int(x.split()[1]) for x in lines if x.startswith("held ")), 0)
        refused = any(x.startswith("refused") for x in lines)
        ev = {"held": held, "refused": refused, "hyptcnlab_connections": lines[-1] if lines else None,
              "stderr": err[-300:]}
        return rc, ev, rc == 0 and (refused or held >= 0.8 * n)

    def vycerpane_spojenia_stop(self, s):
        unit = guest_unit(s)
        rc, out, _ = self.t.guest(f"systemctl stop {unit} 2>/dev/null; sleep 1; {GUEST_DB} -c \"SELECT count(*) FROM "
                                  f"pg_stat_activity WHERE usename = 'hyptcnlab'\" 2>&1 | tail -1")
        return rc, {"hyptcnlab_connections_after": out.strip()}, rc == 0 and out.strip().isdigit()

    def zaseknuta_uloha_start(self, s):
        unit = guest_unit(s)
        # A job of cron's kind (a systemd timer one second out) that hangs in an open transaction.
        job = f"{GUEST_DB} -c 'BEGIN; SELECT count(*) FROM orders; SELECT pg_sleep({int(s['duration_s']) + 60}); COMMIT'"
        rc, out, err = self.t.guest(f"systemd-run --unit {unit} --collect --on-active=1 --timer-property=AccuracySec=100ms "
                                    f"bash -c {shlex.quote(job)} "
                                    f">/dev/null 2>&1; sleep 6; {GUEST_DB} -c \"SELECT count(*) FROM pg_stat_activity "
                                    f"WHERE query LIKE '%pg_sleep%' AND pid <> pg_backend_pid()\"")
        value = out.strip().splitlines()[-1] if out.strip() else ""
        return rc, {"hanging": value, "stderr": err[-300:]}, rc == 0 and value == "1"

    def zaseknuta_uloha_stop(self, s):
        unit = guest_unit(s)
        rc, out, _ = self.t.guest(f"systemctl stop {unit}.timer {unit}.service 2>/dev/null; "
                                  f"{GUEST_DB} -c \"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE "
                                  f"query LIKE '%pg_sleep%' AND pid <> pg_backend_pid()\" >/dev/null; sleep 1; "
                                  f"{GUEST_DB} -c \"SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%pg_sleep%' "
                                  f"AND pid <> pg_backend_pid()\"")
        value = out.strip().splitlines()[-1] if out.strip() else ""
        return rc, {"hanging_after": value}, value == "0"

    # -- H -------------------------------------------------------------------------------------------------------
    def davka_cpu_start(self, s):
        unit = host_unit(s)
        quota = s["params"]["cpu_quota_pct"]
        rc, out, err = self.t.host(["systemd-run", "--user", "--unit", unit, "--collect", "-p", f"CPUQuota={quota}%",
                                    "-p", "Nice=10", "--", "bash", "-c",
                                    "head -c 64G /dev/urandom | xz -T2 -6 > /dev/null"])
        return rc, {"unit": unit, "cpu_quota_pct": quota, "stderr": err[-300:]}, rc == 0

    def davka_cpu_stop(self, s):
        unit = host_unit(s)
        _, usage, _ = self.t.host(["systemctl", "--user", "show", "-p", "CPUUsageNSec", "--value", unit + ".service"])
        rc, _, err = self.t.host(["systemctl", "--user", "stop", unit + ".service"])
        cpu_s = int(usage.strip()) / 1e9 if usage.strip().isdigit() else None
        return rc, {"cpu_s": cpu_s, "stderr": err[-200:]}, cpu_s is not None and cpu_s > 0.5 * s["duration_s"]

    def zaloha_vm_start(self, s):
        # A real backup: the neighbour's disk read while it runs (-U), compressed into a qcow2 on the HDD (sdb, not
        # the SSD of the VM disks), at most rate_mb_s, under ionice class best-effort 7; the step's own output is
        # removed at its stop (BACKUPS holds no more than the running backup).
        unit = host_unit(s)
        source = vm_row(self.t.p, s["params"]["source_vm"])
        disk = disk_of(self.t, source["domain"])
        rate = int(s["params"]["rate_mb_s"] * 2**20)
        BACKUPS.mkdir(parents=True, exist_ok=True)
        out = BACKUPS / f"{unit}.qcow2"
        rc, _, err = self.t.host(["systemd-run", "--user", "--unit", unit, "-p", "Nice=10",
                                  "-p", "IOSchedulingClass=best-effort", "-p", "IOSchedulingPriority=7", "--",
                                  "qemu-img", "convert", "-U", "-c", "-r", str(rate), "-O", "qcow2", disk, str(out)])
        return rc, {"unit": unit, "disk": disk, "out": str(out), "rate_b_s": rate, "stderr": err[-300:]}, rc == 0

    def zaloha_vm_stop(self, s):
        unit = host_unit(s)
        out = BACKUPS / f"{unit}.qcow2"
        _, active, _ = self.t.host(["systemctl", "--user", "is-active", unit + ".service"])
        _, result, _ = self.t.host(["systemctl", "--user", "show", "-p", "Result", "--value", unit + ".service"])
        self.t.host(["systemctl", "--user", "stop", unit + ".service"])
        self.t.host(["systemctl", "--user", "reset-failed", unit + ".service"])
        size = out.stat().st_size if out.exists() else 0
        out.unlink(missing_ok=True)
        state = active.strip()
        return 0, {"state_at_stop": state, "result": result.strip(), "backup_bytes": size}, \
            size > 0 and (state == "active" or result.strip() == "success")


BACKUPS = Path.home() / "hyptcn3-v6-zaloha"  # On sdb (the HDD); only the running backup's file lives here.


def disk_of(target, domain):
    rc, out, _ = target.host(["virsh", "-c", "qemu:///session", "domblklist", domain, "--details"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[1] == "disk":
            return parts[3]
    raise ValueError(f"no disk of domain {domain}")


class StormThread(threading.Thread):
    """V3 retry_storm: clients that retry hard for a short while (every request with User-Agent hyptcn-v6-storm/1)."""

    def __init__(self, target, rps, retries, duration_s):
        super().__init__(daemon=True)
        self.t, self.rps, self.retries, self.duration = target, rps, retries, duration_s
        self.halt, self.counts = threading.Event(), {"sent": 0, "ok": 0, "http_5xx": 0, "http_other": 0, "error": 0}

    def one(self, path):
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.t.url(path), headers={"User-Agent": V0_AGENT + "storm/1"})
            self.counts["sent"] += 1
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    r.read(65536)
                    self.counts["ok"] += 1
                    return
            except urllib.error.HTTPError as e:
                self.counts["http_5xx" if e.code >= 500 else "http_other"] += 1
                if e.code < 500:
                    return
            except OSError:
                self.counts["error"] += 1
            if attempt < self.retries:
                time.sleep(0.05)  # The storm: no back-off worth the name.

    def run(self):
        end = time.monotonic() + self.duration
        pool = []
        while not self.halt.is_set() and time.monotonic() < end:
            tick = time.monotonic()
            pool = [t for t in pool if t.is_alive()]
            for _ in range(self.rps):
                if len(pool) < 64:
                    th = threading.Thread(target=self.one, args=("/api/catalog?page=1",), daemon=True)
                    th.start()
                    pool.append(th)
            self.halt.wait(max(0, 1 - (time.monotonic() - tick)))
        for th in pool:
            th.join(10)


def record_line(path, row):
    with Path(path).open("a") as out:
        out.write(json.dumps(row, sort_keys=True) + "\n")


def execute_step(steps, s, origin, executed, *, clock=time.time, sleep=time.sleep, halt=None):
    """One step by EXEC_RULE; its line in `executed`. The stop always runs once the start was tried."""
    halt = halt or threading.Event()
    planned_start, planned_end = origin + s["t_s"], origin + s["t_s"] + s["duration_s"]
    row = {"schema": EXECUTED_SCHEMA, "id": s["id"], "session": s["session"], "vm": s["vm"], "layer": s["layer"],
           "type": s["type"], "params": s.get("params", {}), "planned_start_unix": round(planned_start, 3),
           "planned_end_unix": round(planned_end, 3)}
    while not halt.is_set() and clock() < planned_start:
        sleep(min(1.0, max(0.0, planned_start - clock())))
    if halt.is_set():
        record_line(executed, dict(row, executed=False, reason="halted before the start"))
        return row
    row["start_unix"] = round(clock(), 3)
    try:
        rc, ev, effect = getattr(steps, s["type"] + "_start")(s)
    except Exception as exc:  # The stop must still run.
        rc, ev, effect = 1, {"exception": f"{type(exc).__name__}: {exc}"[:300]}, False
    row.update(rc_start=rc, evidence_start=ev, effect_start=bool(effect), started_unix=round(clock(), 3))
    while not halt.is_set() and clock() < planned_end:
        sleep(min(1.0, max(0.0, planned_end - clock())))
    row["stop_unix"] = round(clock(), 3)
    try:
        rc2, ev2, effect2 = getattr(steps, s["type"] + "_stop")(s)
    except Exception as exc:
        rc2, ev2, effect2 = 1, {"exception": f"{type(exc).__name__}: {exc}"[:300]}, False
    row.update(rc_stop=rc2, evidence_stop=ev2, effect_stop=bool(effect2), end_unix=round(clock(), 3),
               halted=halt.is_set())
    row["executed"] = True
    row["effect"] = bool(effect) and bool(effect2)
    record_line(executed, row)
    return row


def origin_of(args):
    if args.origin_unix is not None:
        return float(args.origin_unix)
    path = Path(args.origin_file)
    deadline = time.time() + args.origin_wait_s
    while not path.exists():
        if time.time() > deadline:
            raise TimeoutError(f"no origin file {path} within {args.origin_wait_s} s")
        time.sleep(1)
    return path.stat().st_mtime


def selected_steps(steps, session, vm, host_steps=False, only_host=False):
    """The steps of one session and VM an executor runs: without H, with H (--host-steps, D0) or only H (--only-host,
    HOST_RULE of skuska/dummy_v6.py: the host's steps in an executor of their own, which the end of the host VM's
    session does not stop)."""
    return [s for s in steps if s["session"] == session and s["vm"] == vm
            and ((s["layer"] == "H") if only_host else (s["layer"] != "H" or host_steps))]


def run(args, p):
    plan = read_plan(args.plan)
    selected = selected_steps(plan["steps"], args.session, args.vm, args.host_steps, args.only_host)
    origin = origin_of(args)
    halt = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda *_: halt.set())
    record_line(args.executed, {"schema": EXECUTED_SCHEMA, "kind": "origin", "session": args.session, "vm": args.vm,
                                "origin_unix": origin, "steps": [s["id"] for s in selected], "pid": os.getpid()})
    threads = []
    for s in selected:
        steps = Steps(Target(p, args.vm))
        th = threading.Thread(target=execute_step, args=(steps, s, origin, args.executed), kwargs={"halt": halt})
        th.start()
        threads.append(th)
    for th in threads:
        while th.is_alive():
            th.join(1)
    return 0


def one_step(args, p):
    """D0: one step alone, now, with its duration (default the middle of its range)."""
    layer = next(layer for layer in LAYERS if args.type in TYPES[layer])
    low, high = p["v6"][layer]["types"][args.type]["duration_s"]
    duration = args.duration_s if args.duration_s is not None else (low + high) / 2
    s = {"id": f"D0-{args.vm}-{args.type}", "session": "D0", "vm": args.vm, "layer": layer, "type": args.type,
         "t_s": 0.0, "duration_s": duration}
    s["params"] = step_params(p, s, random.Random(seed_of(p, "params", "D0", args.vm, args.type)))
    row = execute_step(Steps(Target(p, args.vm)), s, time.time(), args.executed)
    print(json.dumps(row, sort_keys=True))
    return 0 if row.get("effect") else 1


# ---------------------------------------------------------------------------------------------------------------
# V0 background: health checks, monitoring scrapes and bots of one VM, logged line by line.

BOT_PATHS = ["/robots.txt", "/sitemap.xml", "/wp-login.php", "/.env", "/admin/", "/phpmyadmin/", "/xmlrpc.php",
             "/.git/config", "/cgi-bin/luci", "/api/v1/users", "/favicon.ico", "/server-status"]


def background(args, p):
    v0, target = p["v6"]["V0"], Target(p, args.vm)
    rng = random.Random(seed_of(p, "V0", args.vm, int(time.time())))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    log = out / f"v0_{args.vm}.jsonl"
    stop = Path(args.stop_file)
    lock = threading.Lock()

    def hit(kind, url):
        start = time.time()
        req = urllib.request.Request(url, headers={"User-Agent": f"{V0_AGENT}{kind}/1"})
        status, size, error = None, 0, None
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                status, size = r.status, len(r.read(1 << 20))
        except urllib.error.HTTPError as e:
            status = e.code
        except OSError as e:
            error = f"{type(e).__name__}: {e}"[:200]
        with lock:
            record_line(log, {"kind": kind, "url": url, "status": status, "bytes": size, "error": error,
                              "t_unix": round(start, 3), "ms": round((time.time() - start) * 1000, 1)})

    def every(seconds, kind, url_of):
        nxt = time.monotonic()
        while not stop.exists():
            hit(kind, url_of())
            nxt += seconds
            time.sleep(max(0, nxt - time.monotonic()))

    bots = v0["bots"]

    def bot_loop():
        while not stop.exists():
            # A request opens a burst with the probability bursts_per_h / (per_min x 60): bursts_per_h on average.
            if bots["per_min"] and rng.random() < bots["bursts_per_h"] / (bots["per_min"] * 60):
                for _ in range(rng.randint(*bots["burst_requests"])):
                    hit("bot", target.url(rng.choice(BOT_PATHS) + f"?r={rng.randint(0, 99999)}"))
                    time.sleep(rng.uniform(0.05, 0.3))
            else:
                hit("bot", target.url(rng.choice(BOT_PATHS)))
            time.sleep(rng.expovariate(bots["per_min"] / 60) if bots["per_min"] else 60)

    threads = [threading.Thread(target=every, args=(v0["health_every_s"], "health", lambda: target.url("/healthz")),
                                daemon=True),
               threading.Thread(target=every, args=(v0["metrics_every_s"], "metrics",
                                                    lambda: target.url("/metrics", target.row["metrics_port"])),
                                daemon=True),
               threading.Thread(target=bot_loop, daemon=True)]
    for th in threads:
        th.start()
    while not stop.exists():
        time.sleep(1)
    return 0


# ---------------------------------------------------------------------------------------------------------------

def provision(args, p):
    """Copy lab/v6/provision_v6.sh into the guest through the agent and run it with the v6 ssh key (once per image)."""
    target = Target(p, args.vm)
    key = Path(os.path.expanduser(p["v6"]["ssh_key"]) + ".pub").read_text().strip()
    script = (ROOT / "lab/v6/provision_v6.sh").read_text()
    command = (f"cat > /root/provision_v6.sh <<'HYPTCN_V6_EOF'\n{script}\nHYPTCN_V6_EOF\n"
               f"bash /root/provision_v6.sh {shlex.quote(key)} {shlex.quote(target.row['domain'])} "
               f"> /root/provision_v6.log 2>&1; r=$?; "
               f"tail -40 /root/provision_v6.log; exit $r")
    rc, out, err = target.guest(command, timeout=900)
    print(out)
    print(err, file=sys.stderr)
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--protocol", type=Path, required=True)
    sub = ap.add_subparsers(dest="command", required=True)
    pl = sub.add_parser("plan")
    pl.add_argument("--sessions", type=Path, required=True)
    pl.add_argument("--out", type=Path, required=True)
    pl.add_argument("--scale", default="")
    d0 = sub.add_parser("plan-d0", help="D0_RULE: every type once in one session of one VM")
    d0.add_argument("--session-id", required=True)
    d0.add_argument("--vm", required=True)
    d0.add_argument("--length-s", type=float, default=3600)
    d0.add_argument("--out", type=Path, required=True)
    r = sub.add_parser("run")
    r.add_argument("--plan", type=Path, required=True)
    r.add_argument("--session", required=True)
    r.add_argument("--vm", required=True)
    r.add_argument("--executed", type=Path, required=True)
    r.add_argument("--origin-unix", type=float)
    r.add_argument("--origin-file")
    r.add_argument("--origin-wait-s", type=float, default=1800)
    hosts = r.add_mutually_exclusive_group()
    hosts.add_argument("--host-steps", action="store_true", help="also the H steps of the session")
    hosts.add_argument("--only-host", action="store_true", help="only the H steps of the session (HOST_RULE)")
    st = sub.add_parser("step")
    st.add_argument("--vm", required=True)
    st.add_argument("--type", required=True, choices=[t for layer in LAYERS for t in TYPES[layer]])
    st.add_argument("--duration-s", type=float)
    st.add_argument("--executed", type=Path, required=True)
    bg = sub.add_parser("background")
    bg.add_argument("--vm", required=True)
    bg.add_argument("--out", type=Path, required=True)
    bg.add_argument("--stop-file", required=True)
    pv = sub.add_parser("provision")
    pv.add_argument("--vm", required=True)
    a = ap.parse_args(argv)
    p = json.loads(a.protocol.read_text())
    problems = v6_problems(p)
    if problems:
        ap.exit(2, "sum_v6: " + "; ".join(problems) + "\n")
    if a.command == "plan":
        plan = plan_test(p, json.loads(a.sessions.read_text()), parse_scale(a.scale))
        write_plan(a.out, plan)
        print(json.dumps(plan["header"], sort_keys=True))
        return 0
    if a.command == "plan-d0":
        plan = plan_d0(p, {"id": a.session_id, "length_s": a.length_s}, a.vm)
        write_plan(a.out, plan)
        print(json.dumps(plan["header"], sort_keys=True))
        return 0
    if a.command == "run":
        if (a.origin_unix is None) == (a.origin_file is None):
            ap.error("run needs exactly one of --origin-unix and --origin-file")
        return run(a, p)
    if a.command == "step":
        return one_step(a, p)
    if a.command == "background":
        return background(a, p)
    return provision(a, p)


if __name__ == "__main__":
    raise SystemExit(main())
