"""Experiment runner: sweeps schemes and parameters over many seeds.

    python3 experiments.py --suite overhead --seeds 20
    python3 experiments.py --suite attacks  --seeds 20
    python3 experiments.py --suite all --seeds 3 --out results_test    # quick test

Writes raw per-run CSVs and summary CSVs (mean, sd, 95 % CI; attack success is
pooled over seeds with a Wilson 95 % interval) into the output folder.
Traffic jitter is ON (5 ms) so that seeds produce different traffic.
"""
import argparse
import csv
import math
import os
import statistics
import time
from types import SimpleNamespace

import run_attack_baseline as rab
import run_scheme1 as rs1
import run_scheme2 as rs2
import run_cumac as rcu
from sim import bus_load

COMMON = dict(duration=60.0, cmd_rate_hz=10.0, elements=6, bg_senders=6,
              bg_period_ms=100.0, jitter_ms=5.0, stuffing="worst",
              attack="none", attack_start=20.0, attack_period_ms=100.0,
              attack_count=100, record_s=10.0, forge_ahead=10,
              mac="hmac", window=32, timeout_ms=None,
              tag_bytes=4, batch_size=6, resync=False, depth=4, seed=1)

T95 = {1: 12.71, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31,
       9: 2.26, 10: 2.23, 14: 2.14, 19: 2.09, 24: 2.06, 29: 2.05}


def t_crit(df):
    keys = [k for k in T95 if k <= df]
    return T95[max(keys)] if keys else 1.96


def wilson(k, n, z=1.96):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - h) / d, (c + h) / d


def label(scheme, a):
    """Readable names used in the CSVs and on the plots."""
    if scheme == "baseline":
        return "Baseline (no protection)"
    if scheme == "scheme1":
        return f"Truncated MAC + counter, {8 * a.tag_bytes}-bit tag"
    if scheme == "cumac":
        return (f"CuMAC-style, {8 * a.tag_bytes}-bit segments x{a.depth} "
                f"({8 * a.tag_bytes * a.depth}-bit full)")
    return (f"Batched MAC N={a.batch_size}, {8 * a.tag_bytes}-bit tag"
            + (" + resync" if a.resync else ""))


def run_one(scheme, **over):
    cfg = {**COMMON, **over}
    if scheme in ("scheme1", "cumac") and cfg["timeout_ms"] is None:
        cfg["timeout_ms"] = 50.0
    a = SimpleNamespace(**cfg)
    if scheme == "baseline":
        sim, impl = rab.run(a)
    elif scheme == "scheme1":
        sim, impl = rs1.run(a)
    elif scheme == "cumac":
        sim, impl = rcu.run(a)
    else:
        sim, impl = rs2.run(a)

    cmds = [f for f in sim.log if f.kind == "process_data"]
    legit_sent = sum(1 for f in cmds if f.meta.get("origin") == "legit")
    group = a.batch_size if scheme == "scheme2" else 1
    eligible = (legit_sent // group) * group
    full_eligible = max(0, legit_sent - (a.depth - 1)) if scheme == "cumac" else ""
    sent = {o: sum(1 for f in cmds if f.meta.get("origin") == o)
            for o in ("replay", "injection")}
    acc = {o: sum(1 for _, _, org in impl.accepted if org == o)
           for o in ("legit", "replay", "injection")}
    if scheme == "baseline":
        lat = [1000 * (f.t_end - f.t_request) for f in cmds
               if f.meta.get("origin") == "legit"]
    else:
        lat = [1000 * s for o, s in impl.verify_latency if o == "legit"]
    lat.sort()
    if scheme == "cumac":
        flat = sorted(1000 * x for o, x in impl.full_latency if o == "legit")
        full_acc = impl.accepted_full.count("legit")
        inj_full = impl.accepted_full.count("injection")
        rep_full = impl.accepted_full.count("replay")
    else:
        flat, full_acc, inj_full, rep_full = [], "", "", ""
    return {
        "scheme": scheme, "label": label(scheme, a),
        "tag_bytes": "" if scheme == "baseline" else a.tag_bytes,
        "batch_size": a.batch_size if scheme == "scheme2" else "",
        "resync": int(a.resync) if scheme == "scheme2" else "",
        "bg_senders": a.bg_senders, "attack": a.attack, "attack_count": a.attack_count,
        "seed": a.seed,
        "bus_load_pct": 100 * bus_load(sim.log, a.duration),
        "frames": len(sim.log),
        "legit_eligible": eligible, "legit_accepted": acc["legit"],
        "false_rej_pct": 100 * max(0.0, 1 - acc["legit"] / eligible) if eligible else 0.0,
        "lat_mean_ms": statistics.mean(lat) if lat else float("nan"),
        "lat_p95_ms": lat[int(0.95 * (len(lat) - 1))] if lat else float("nan"),
        "replay_sent": sent["replay"], "replay_acc": acc["replay"],
        "inj_sent": sent["injection"], "inj_acc": acc["injection"],
        "mac_ops": getattr(impl, "mac_ops", ""),
        "depth": a.depth if scheme == "cumac" else "",
        "lat_full_mean_ms": statistics.mean(flat) if flat else "",
        "legit_full_eligible": full_eligible, "legit_full": full_acc,
        "replay_full": rep_full, "inj_full": inj_full,
    }


def configs_overhead():
    for bg in (6, 12):
        yield "baseline", dict(bg_senders=bg)
        for t in (1, 2, 4, 6):
            yield "scheme1", dict(bg_senders=bg, tag_bytes=t)
        for n in (3, 6, 12):
            for t in (1, 2, 4, 6):
                yield "scheme2", dict(bg_senders=bg, tag_bytes=t, batch_size=n)
        for t, d in ((1, 2), (1, 4), (2, 2), (2, 4), (3, 4)):
            yield "cumac", dict(bg_senders=bg, tag_bytes=t, depth=d)


def configs_attacks():
    heavy = dict(attack="both", attack_count=3000, attack_period_ms=10.0)
    yield "baseline", dict(**heavy)
    for t in (1, 4):
        yield "scheme1", dict(tag_bytes=t, **heavy)
        yield "scheme2", dict(tag_bytes=t, batch_size=6, resync=False, **heavy)
        yield "scheme2", dict(tag_bytes=t, batch_size=6, resync=True, **heavy)
    for t, d in ((1, 4), (2, 4)):
        yield "cumac", dict(tag_bytes=t, depth=d, **heavy)


SUITES = {"overhead": configs_overhead, "attacks": configs_attacks}
FIELDS = ["scheme", "label", "tag_bytes", "batch_size", "resync", "bg_senders",
          "attack", "attack_count", "seed", "bus_load_pct", "frames", "legit_eligible",
          "legit_accepted", "false_rej_pct", "lat_mean_ms", "lat_p95_ms",
          "replay_sent", "replay_acc", "inj_sent", "inj_acc", "mac_ops",
          "depth", "lat_full_mean_ms", "legit_full_eligible", "legit_full",
          "replay_full", "inj_full"]


def mean_ci(values):
    values = [v for v in values if v == v]
    if not values:
        return float("nan"), float("nan"), float("nan")
    m = statistics.mean(values)
    if len(values) < 2:
        return m, 0.0, 0.0
    sd = statistics.stdev(values)
    return m, sd, t_crit(len(values) - 1) * sd / math.sqrt(len(values))


def summarise(rows, path):
    groups = {}
    for r in rows:
        key = (r["label"], r["bg_senders"], r["attack"])
        groups.setdefault(key, []).append(r)
    cols = ["label", "scheme", "tag_bytes", "batch_size", "resync", "depth",
            "bg_senders", "attack", "n_runs"]
    for m in ("bus_load_pct", "lat_mean_ms", "lat_p95_ms", "false_rej_pct", "mac_ops",
              "lat_full_mean_ms"):
        cols += [f"{m}_mean", f"{m}_sd", f"{m}_ci95"]
    cols += ["replay_success_pct", "replay_ci_lo_pct", "replay_ci_hi_pct",
             "inj_success_pct", "inj_ci_lo_pct", "inj_ci_hi_pct",
             "inj_theory_pct_per_attempt", "inj_full_success_pct", "legit_full_verified_pct"]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for (lab, bg, atk), rs in groups.items():
            first = rs[0]
            row = [lab, first["scheme"], first["tag_bytes"], first["batch_size"],
                   first["resync"], first["depth"], bg, atk, len(rs)]
            for m in ("bus_load_pct", "lat_mean_ms", "lat_p95_ms", "false_rej_pct",
                      "mac_ops", "lat_full_mean_ms"):
                vals = [float(r[m]) for r in rs if r[m] != ""]
                row += [f"{x:.4f}" for x in mean_ci(vals)]
            rk, rn = sum(r["replay_acc"] for r in rs), sum(r["replay_sent"] for r in rs)
            ik, inn = sum(r["inj_acc"] for r in rs), sum(r["inj_sent"] for r in rs)
            rl, rh = wilson(rk, rn)
            il, ih = wilson(ik, inn)
            row += [f"{100 * rk / rn:.4f}" if rn else "", f"{100 * rl:.4f}" if rn else "",
                    f"{100 * rh:.4f}" if rn else "",
                    f"{100 * ik / inn:.4f}" if inn else "", f"{100 * il:.4f}" if inn else "",
                    f"{100 * ih:.4f}" if inn else "",
                    f"{100 * 2.0 ** (-8 * first['tag_bytes']):.6f}"
                    if first["tag_bytes"] != "" else ""]
            if first["scheme"] == "cumac":
                ifull = sum(r["inj_full"] for r in rs)
                lf = sum(r["legit_full"] for r in rs)
                le = sum(r["legit_full_eligible"] for r in rs)
                row += [f"{100 * ifull / inn:.4f}" if inn else "",
                        f"{100 * lf / le:.4f}" if le else ""]
            else:
                row += ["", ""]
            w.writerow(row)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--suite", choices=["overhead", "attacks", "all"], default="all")
    p.add_argument("--seeds", type=int, default=20)
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--out", default="results")
    args = p.parse_args()
    COMMON["duration"] = args.duration
    os.makedirs(args.out, exist_ok=True)

    for name in (["overhead", "attacks"] if args.suite == "all" else [args.suite]):
        cfgs = list(SUITES[name]())
        rows, t0 = [], time.time()
        for i, (scheme, over) in enumerate(cfgs, 1):
            for seed in range(1, args.seeds + 1):
                rows.append(run_one(scheme, seed=seed, **over))
            print(f"[{name}] config {i}/{len(cfgs)} done "
                  f"({rows[-1]['label']}, bg={rows[-1]['bg_senders']}) "
                  f"- {time.time() - t0:.0f} s elapsed", flush=True)
        raw = os.path.join(args.out, f"raw_{name}.csv")
        with open(raw, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows)
        summarise(rows, os.path.join(args.out, f"summary_{name}.csv"))
        print(f"Wrote {raw} and summary_{name}.csv")


if __name__ == "__main__":
    main()
