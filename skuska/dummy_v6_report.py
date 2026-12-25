"""Criteria 4 and 6 of the dummy tests of protocol v6 from their records (the lead's design
~/hyptcn3-logs/v6/NAVRH_PROTOKOL_V6_PREVADZKA.sk.md section 6). A dummy test never counts towards a dataset.

    .venv/bin/python -m skuska.dummy_v6_report --protocol config/dummy-v6.json --test-dir data/collections/dummy-v6/<test>
                                               --out DIR [--test-dir ...] [--audit-name audit_v6.json]

--audit-name names the v6 audit file of each session: audit_v6.json is the driver's; a later classification of the
same audit (scripts.audit_v6 classify --out, e.g. after TIMEOUT_RULE for D0) is written beside it under another name.

VISIBLE_RULE (criterion 4: the noise is seen in the features): per noise type, the snapshots whose time lies in a window
of that type (audit_v6.json windows, start to end plus the horizon) against the clean snapshots of the same VMs (no
label at all and outside every event window with its grace; the profiles of the VMs differ, so a pool of both would
measure the VM, not the noise); for mem_changed_ratio and mem_entropy_mean of the row
and for the per-bin changed ratio and entropy (perbin, every bin of every row) the medians and the two-sample
Kolmogorov-Smirnov statistic D, and one ECDF chart per type (SVG). Full snapshots (je_plna) and invalid rows are left
out: they carry no differences.

WINDOWS_RULE (the lead's note of 2026-12-24T20:25:25Z, point 3): per test the planned events and controls
(sessions.json), those the v6 audit dropped (class B, dropped_trials) and every executed V2/V3 step
(sum_vykonany_<vm>.jsonl, its start to its end against the session's origin) that overlaps a protected window of an
event or a control of its session (scripts/sum_v6.py protected, v6.exclusion_s); the target is 0. Beside it the
zberac_io windows of each session (ZBERAC_IO_RULE of scripts/audit_v6.py) and the TIMEOUT_RULE timeouts inside and
outside them, and the retries of V0 per session (RETRY_RULE of scripts/audit_v6.py: requests, retries, their share,
deviations by kind; the lead's note of 2026-12-24T22:56:06Z).

SIZE_RULE (criterion 6): per session the bytes of raw/ and of raw/ compressed as the cold packs of v5 compress it
(tar | zstd -9 --long=30 -T1), from the driver's after record; the ratio and the bytes of one run.
"""
import argparse
import json
from pathlib import Path

import numpy as np

from features import archive
from features.snapshot import MENA
from scripts import sum_v6

COLUMNS = ("mem_changed_ratio", "mem_entropy_mean")
PERBIN = {"perbin_changed_ratio": 0, "perbin_entropy_mean": 2}  # The planes of perbin (features/perbin.py).


def ks(a, b):
    """The two-sample Kolmogorov-Smirnov statistic D of a and b (sup of the ECDF difference)."""
    a, b = np.sort(np.asarray(a, float)), np.sort(np.asarray(b, float))
    if not len(a) or not len(b):
        return None
    grid = np.concatenate([a, b])
    return float(np.max(np.abs(np.searchsorted(a, grid, "right") / len(a) - np.searchsorted(b, grid, "right") / len(b))))


def session_rows(session_dir, audit_name):
    """(times, matrix, perbin, valid, full, windows, events) of one audited dummy session, or None."""
    session_dir = Path(session_dir)
    v6 = session_dir / audit_name
    if not v6.exists():
        return None
    doc = json.loads(v6.read_text())
    audit = json.loads(Path(doc["audit"]).read_text())["values"]
    data = archive.load(audit["features"])
    meta = json.loads((session_dir / "session.json").read_text())
    origin = doc.get("measure_start_unix")
    events = [(origin + e["start_s"] - 1, origin + e["start_s"] + e["duration_s"] + 60) for e in meta.get("events") or []] \
        if origin else []
    matrix = np.asarray(data["matica"], float)
    full = matrix[:, MENA.index("je_plna")] > 0 if "je_plna" in MENA else np.zeros(len(matrix), bool)
    return (np.asarray(data["casy"], float), matrix, np.asarray(data["perbin"], float), np.asarray(data["valid"], bool),
            full, doc["windows"], events)


def visible(test_dirs, audit_name):
    """VISIBLE_RULE over every audited session of the test directories."""
    samples, vms = {}, {}  # kind -> {metric: [values in its windows]}, kind -> {VM}
    clean_by_vm = {}  # VM -> {metric: [values of its clean rows]}
    for test_dir in test_dirs:
        for v6 in sorted(Path(test_dir).glob(f"*/*/{audit_name}")):
            rows = session_rows(v6.parent, audit_name)
            if rows is None:
                continue
            vm = v6.parent.parent.name
            clean = clean_by_vm.setdefault(vm, {m: [] for m in (*COLUMNS, *PERBIN)})
            times, matrix, perbin, valid, full, windows, events = rows
            usable = valid & ~full
            labelled = np.zeros(len(times), bool)
            for w in windows:
                inside = (times >= w["start_unix"]) & (times <= w["horizon_end_unix"]) & usable
                labelled |= (times >= w["start_unix"]) & (times <= w["horizon_end_unix"])
                if not inside.any():
                    continue
                bucket = samples.setdefault(w["kind"], {m: [] for m in (*COLUMNS, *PERBIN)})
                vms.setdefault(w["kind"], set()).add(vm)
                add(bucket, matrix[inside], perbin[inside])
            in_event = np.zeros(len(times), bool)
            for a, b in events:
                in_event |= (times >= a) & (times <= b)
            add(clean, matrix[usable & ~labelled & ~in_event], perbin[usable & ~labelled & ~in_event])
    out, cleans = {}, {}
    for kind, bucket in sorted(samples.items()):
        clean = cleans[kind] = {m: [x for vm in sorted(vms[kind]) for x in clean_by_vm[vm][m]]
                                for m in (*COLUMNS, *PERBIN)}
        out[kind] = {metric: {"n_in": len(bucket[metric]), "n_clean": len(clean[metric]),
                              "median_in": median(bucket[metric]), "median_clean": median(clean[metric]),
                              "ks_d": ks(bucket[metric], clean[metric])}
                     for metric in (*COLUMNS, *PERBIN)}
        out[kind]["vms"] = sorted(vms[kind])
    return out, samples, cleans


def add(bucket, matrix, perbin):
    for column in COLUMNS:
        bucket[column].extend(matrix[:, MENA.index(column)].tolist())
    for name, plane in PERBIN.items():
        bucket[name].extend(perbin[:, :, plane].ravel().tolist())


def median(values):
    return float(np.median(values)) if len(values) else None


def svg_ecdf(kind, bucket, clean, path):
    """One chart per type: the ECDF of the two row columns, in the windows of `kind` against the clean rows."""
    width, height, pad = 760, 300, 46
    panel = (width - 3 * pad) / 2
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" font-family="sans-serif" '
             f'font-size="11"><rect width="100%" height="100%" fill="#ffffff"/>',
             f'<text x="{pad}" y="18" font-size="13" fill="#222">{kind}: ECDF v oknách typu (oranžová) a čisté riadky '
             f'(modrá)</text>']
    for i, column in enumerate(COLUMNS):
        x0, y0, h = pad + i * (panel + pad), 34, height - 34 - pad
        both = np.asarray(bucket[column] + clean[column], float)
        if not len(both):
            continue
        lo, hi = float(np.percentile(both, 0.5)), float(np.percentile(both, 99.5))
        hi = hi if hi > lo else lo + 1e-9
        parts.append(f'<rect x="{x0}" y="{y0}" width="{panel}" height="{h}" fill="none" stroke="#999"/>')
        parts.append(f'<text x="{x0}" y="{y0 + h + 30}" fill="#222">{column} ({lo:.3g} … {hi:.3g})</text>')
        for values, color in ((clean[column], "#1f6fb4"), (bucket[column], "#e07b00")):
            v = np.sort(np.clip(np.asarray(values, float), lo, hi))
            if not len(v):
                continue
            step = max(1, len(v) // 400)
            points = " ".join(f"{x0 + (x - lo) / (hi - lo) * panel:.1f},{y0 + h - (k + 1) / len(v) * h:.1f}"
                              for k, x in list(enumerate(v))[::step])
            parts.append(f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="1.6"/>')
        parts.append(f'<text x="{x0 + 4}" y="{y0 + 12}" fill="#444">n v oknách {len(bucket[column])}, '
                     f'čistých {len(clean[column])}, D {ks(bucket[column], clean[column]) or 0:.2f}</text>')
    parts.append("</svg>")
    Path(path).write_text("\n".join(parts))


def windows_check(test_dirs, p, audit_name="audit_v6.json"):
    """WINDOWS_RULE over the test directories, the dropped trials, zberac_io and retries from each session's v6 audit
    `audit_name` (the same file criterion 4 reads)."""
    out = {"events_planned": 0, "events_dropped": 0, "controls_planned": 0, "controls_dropped": 0,
           "v2v3_executed": 0, "violations": [], "zberac_io": {}, "retry_5xx": {}}
    for test_dir in test_dirs:
        test_dir = Path(test_dir)
        sessions = {s["id"]: s for s in json.loads((test_dir / "sessions.json").read_text())}
        rows = [json.loads(line) for path in sorted(test_dir.glob("sum_vykonany_*.jsonl"))
                for line in path.read_text().splitlines() if line.strip()]
        origins = {r["session"]: r["origin_unix"] for r in rows if r.get("kind") == "origin"}
        for s in sessions.values():
            out["events_planned"] += len(s.get("events") or [])
            out["controls_planned"] += len(s.get("controls") or [])
        for r in rows:
            if r.get("layer") not in sum_v6.WINDOWED or not r.get("executed") or r.get("session") not in origins:
                continue
            out["v2v3_executed"] += 1
            origin, session = origins[r["session"]], sessions.get(r["session"], {})
            hit = sum_v6.overlaps(r["start_unix"] - origin, r["end_unix"] - origin,
                                  sum_v6.protected(session, p["v6"]["exclusion_s"]))
            if hit:
                out["violations"].append({"step": r["id"], "type": r["type"], "window_s": list(hit),
                                          "step_s": [r["start_unix"] - origin, r["end_unix"] - origin]})
        for v6 in sorted(test_dir.glob(f"*/*/{audit_name}")):
            doc = json.loads(v6.read_text())
            dropped = doc.get("dropped_trials") or []
            out["events_dropped"] += sum(d["trial"] == "event" for d in dropped)
            out["controls_dropped"] += sum(d["trial"] == "control" for d in dropped)
            io = [w for w in doc["windows"] if w["kind"] == "zberac_io"]
            timeouts = {k: [v.get("in_zberac_io"), v.get("outside_zberac_io")]
                        for k, v in (doc.get("timeout_rule") or {}).items() if isinstance(v, dict)}
            out["zberac_io"][doc["session_id"]] = {"windows": len(io), "busy_seconds": sum(w["busy_seconds"] for w in io),
                                                   "failed_requests": sum(w["failed_requests"] for w in io),
                                                   "timeouts_in_out": timeouts}
            retry = doc.get("retry_5xx")  # RETRY_RULE of scripts/audit_v6.py; None before it or under v5.
            out["retry_5xx"][doc["session_id"]] = None if retry is None else {
                k: retry[k] for k in ("requests", "retries", "share", "deviations")}
    return out


def sizes(test_dirs):
    """SIZE_RULE from the driver's after records (dummy_v6.jsonl)."""
    out = []
    for test_dir in test_dirs:
        log = Path(test_dir) / "dummy_v6.jsonl"
        for line in log.read_text().splitlines() if log.exists() else []:
            row = json.loads(line)
            if row.get("event") == "after" and row.get("raw_bytes"):
                out.append({"session": row["session"], "raw_bytes": row["raw_bytes"],
                            "compressed_bytes": row.get("compressed_bytes"), "compress_s": row.get("compress_s"),
                            "ratio": round(row["raw_bytes"] / row["compressed_bytes"], 3)
                            if row.get("compressed_bytes") else None})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--test-dir", type=Path, action="append", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--audit-name", default="audit_v6.json", help="the v6 audit file of each session")
    ap.add_argument("--protocol", type=Path, required=True, help="the protocol of the tests (v6.exclusion_s)")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    stats, samples, clean = visible(a.test_dir, a.audit_name)
    for kind, bucket in samples.items():
        svg_ecdf(kind, bucket, clean[kind], a.out / f"kriterium4_{kind}.svg")
    doc = {"schema": "hyptcn3/dummy-v6-report/1", "tests": [str(p) for p in a.test_dir], "audit_name": a.audit_name,
           "criterion_4": stats,
           "criterion_6": sizes(a.test_dir),
           "windows": windows_check(a.test_dir, json.loads(a.protocol.read_text()), a.audit_name)}
    (a.out / "kriteria_4_6.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: [v["vms"]] + [round(v[m]["ks_d"], 3) for m in ("mem_changed_ratio", "perbin_changed_ratio")]
                      for k, v in stats.items()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
