"""Make figures from the summary CSVs written by experiments.py.

    python3 plot_results.py --in results

Needs matplotlib. Writes PNG files into the same folder.
"""
import argparse
import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def load(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def fnum(x):
    return float(x) if x not in ("", None) else float("nan")


def fig_overhead(rows, out, bg="6"):
    rows = [r for r in rows if r["bg_senders"] == bg]
    base = next(r for r in rows if r["scheme"] == "baseline")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))
    series = [("Truncated MAC + counter (tag per command)", "scheme1", "")]
    series += [(f"Batched MAC, N = {n}", "scheme2", str(n)) for n in (3, 6, 12)]
    series += [(f"CuMAC-style, depth L = {d}", "cumac", str(d)) for d in (2, 4)]
    for name, scheme, n in series:
        if scheme == "cumac":
            # x = bits of tag actually carried in each authentication frame (2 * segment)
            pts = sorted((2 * int(r["tag_bytes"]), r) for r in rows
                         if r["scheme"] == "cumac" and r["depth"] == n)
        else:
            pts = sorted((int(r["tag_bytes"]), r) for r in rows
                         if r["scheme"] == scheme and (scheme == "scheme1" or r["batch_size"] == n))
        if not pts:
            continue
        x = [8 * t for t, _ in pts]
        style = dict(marker="s", ls=":", ms=8, mfc="none") if scheme == "cumac" else dict(marker="o")
        ax1.errorbar(x, [fnum(r["bus_load_pct_mean"]) for _, r in pts],
                     yerr=[fnum(r["bus_load_pct_ci95"]) for _, r in pts],
                     capsize=3, label=name, **style)
        ax2.errorbar(x, [fnum(r["lat_mean_ms_mean"]) for _, r in pts],
                     yerr=[fnum(r["lat_mean_ms_ci95"]) for _, r in pts],
                     capsize=3, label=name, **style)
    ax1.axhline(fnum(base["bus_load_pct_mean"]), color="grey", ls="--", label="Baseline (no protection)")
    ax2.axhline(fnum(base["lat_mean_ms_mean"]), color="grey", ls="--", label="Baseline (no protection)")
    ax1.set_xlabel("Tag bits per authentication frame"); ax1.set_ylabel("Bus load (%)")
    ax1.set_title("Bus load vs tag size")
    ax2.set_xlabel("Tag bits per authentication frame"); ax2.set_ylabel("Mean request-to-verified latency (ms)")
    ax2.set_yscale("log"); ax2.set_title("Latency (immediate acceptance) vs tag size, log scale")
    ax1.legend(fontsize=7, loc="upper left"); ax1.grid(alpha=.3); ax2.grid(alpha=.3, which="both")
    fig.suptitle(f"Cost of authentication, no attack ({bg} background senders; 95 % CI over seeds). "
                 "CuMAC-style costs the same bus load as the truncated MAC with the same frame tag size")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_overhead.png"), dpi=150); plt.close(fig)


def fig_attacks(rows, out):
    order = [r for r in rows if r["scheme"] != "baseline"]
    names = [r["label"] for r in order]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4))

    inj = [fnum(r["inj_success_pct"]) for r in order]
    lo = [fnum(r["inj_ci_lo_pct"]) for r in order]
    hi = [fnum(r["inj_ci_hi_pct"]) for r in order]
    pos = list(range(len(names)))
    axes[0].bar(pos, inj, yerr=[[a - l for a, l in zip(inj, lo)], [h - a for a, h in zip(inj, hi)]],
                capsize=3, color="#c0504d")
    axes[0].axhline(100 * 2 ** -8, color="k", ls="--", lw=1)
    axes[0].text(0.98, 100 * 2 ** -8 * 1.15, "2^-8 = 0.39 % (one guess at a 1-byte tag)",
                 ha="right", va="bottom", fontsize=7, transform=axes[0].get_yaxis_transform())
    axes[0].set_yscale("symlog", linthresh=0.01)
    axes[0].set_title("Injection success (pooled, Wilson 95 % CI)")
    axes[0].set_ylabel("% of forged commands accepted")

    fr = [fnum(r["false_rej_pct_mean"]) for r in order]
    axes[1].bar(pos, fr, yerr=[fnum(r["false_rej_pct_ci95"]) for r in order],
                capsize=3, color="#4f81bd")
    axes[1].set_title("Legitimate commands rejected under attack")
    axes[1].set_ylabel("% rejected")

    ops = [fnum(r["mac_ops_mean"]) for r in order]
    axes[2].bar(pos, ops, color="#9bbb59")
    axes[2].set_yscale("log"); axes[2].set_title("Receiver MAC computations per run")
    for ax in axes:
        ax.set_xticks(pos); ax.set_xticklabels(names)
        ax.tick_params(axis="x", rotation=40, labelsize=7); ax.grid(alpha=.3, axis="y")
        for lab in ax.get_xticklabels():
            lab.set_ha("right")
    fig.suptitle("Under heavy replay + injection attack (3,000 attempts of each, 10 ms apart)")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_attacks.png"), dpi=150); plt.close(fig)


def fig_cumac(rows, out, bg="6"):
    rows = [r for r in rows if r["bg_senders"] == bg and r["scheme"] == "cumac"]
    if not rows:
        return
    rows.sort(key=lambda r: (int(r["depth"]), int(r["tag_bytes"])))
    names = [r["label"].replace(", ", ",\n", 1) for r in rows]
    fig, ax = plt.subplots(figsize=(10, 4.4))
    xs = range(len(rows))
    imm = [fnum(r["lat_mean_ms_mean"]) for r in rows]
    full = [fnum(r["lat_full_mean_ms_mean"]) for r in rows]
    ax.bar([x - 0.2 for x in xs], imm, 0.4, label="Immediate acceptance (weak strength)")
    ax.bar([x + 0.2 for x in xs], full, 0.4, label="Full strength reached")
    ax.set_xticks(list(xs)); ax.set_xticklabels(names, fontsize=7)
    ax.set_ylabel("Mean request-to-verified latency (ms)")
    ax.set_title("CuMAC-style: latency to immediate vs full-strength verification (no attack)")
    ax.legend(fontsize=8); ax.grid(alpha=.3, axis="y")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_cumac.png"), dpi=150); plt.close(fig)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--in", dest="folder", default="results")
    a = p.parse_args()
    ov = load(os.path.join(a.folder, "summary_overhead.csv"))
    fig_overhead(ov, a.folder)
    fig_cumac(ov, a.folder)
    fig_attacks(load(os.path.join(a.folder, "summary_attacks.csv")), a.folder)
    print("Wrote fig_overhead.png, fig_cumac.png and fig_attacks.png in", a.folder)


if __name__ == "__main__":
    main()
