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
    series = [("Scheme 1 (tag per command)", "scheme1", "")]
    series += [(f"Scheme 2, N = {n}", "scheme2", str(n)) for n in (3, 6, 12)]
    for name, scheme, n in series:
        pts = sorted((int(r["tag_bytes"]), r) for r in rows
                     if r["scheme"] == scheme and (scheme == "scheme1" or r["batch_size"] == n))
        x = [8 * t for t, _ in pts]
        ax1.errorbar(x, [fnum(r["bus_load_pct_mean"]) for _, r in pts],
                     yerr=[fnum(r["bus_load_pct_ci95"]) for _, r in pts],
                     marker="o", capsize=3, label=name)
        ax2.errorbar(x, [fnum(r["lat_mean_ms_mean"]) for _, r in pts],
                     yerr=[fnum(r["lat_mean_ms_ci95"]) for _, r in pts],
                     marker="o", capsize=3, label=name)
    ax1.axhline(fnum(base["bus_load_pct_mean"]), color="grey", ls="--", label="Unprotected baseline")
    ax2.axhline(fnum(base["lat_mean_ms_mean"]), color="grey", ls="--", label="Unprotected baseline")
    ax1.set_xlabel("Tag length (bits)"); ax1.set_ylabel("Bus load (%)")
    ax1.set_title("Bus load vs tag length")
    ax2.set_xlabel("Tag length (bits)"); ax2.set_ylabel("Mean request-to-verified latency (ms)")
    ax2.set_yscale("log"); ax2.set_title("Latency vs tag length (log scale)")
    ax1.legend(fontsize=8); ax1.grid(alpha=.3); ax2.grid(alpha=.3, which="both")
    fig.suptitle(f"Cost of authentication, no attack ({bg} background senders; 95 % CI over seeds)")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_overhead.png"), dpi=150); plt.close(fig)


def fig_attacks(rows, out):
    order = [r for r in rows if r["scheme"] != "baseline"]
    names = [r["label"] for r in order]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4))

    inj = [fnum(r["inj_success_pct"]) for r in order]
    lo = [fnum(r["inj_ci_lo_pct"]) for r in order]
    hi = [fnum(r["inj_ci_hi_pct"]) for r in order]
    axes[0].bar(names, inj, yerr=[[a - l for a, l in zip(inj, lo)], [h - a for a, h in zip(inj, hi)]],
                capsize=3, color="#c0504d")
    axes[0].axhline(100 * 2 ** -8, color="k", ls="--", lw=1)
    axes[0].text(0.98, 100 * 2 ** -8 * 1.15, "2^-8 = 0.39 % (one guess at a 1-byte tag)",
                 ha="right", va="bottom", fontsize=7, transform=axes[0].get_yaxis_transform())
    axes[0].set_yscale("symlog", linthresh=0.01)
    axes[0].set_title("Injection success (pooled, Wilson 95 % CI)")
    axes[0].set_ylabel("% of forged commands accepted")

    fr = [fnum(r["false_rej_pct_mean"]) for r in order]
    axes[1].bar(names, fr, yerr=[fnum(r["false_rej_pct_ci95"]) for r in order],
                capsize=3, color="#4f81bd")
    axes[1].set_title("Legitimate commands rejected under attack")
    axes[1].set_ylabel("% rejected")

    ops = [fnum(r["mac_ops_mean"]) for r in order]
    axes[2].bar(names, ops, color="#9bbb59")
    axes[2].set_yscale("log"); axes[2].set_title("Receiver MAC computations per run")
    for ax in axes:
        ax.tick_params(axis="x", rotation=40); ax.grid(alpha=.3, axis="y")
        for lab in ax.get_xticklabels():
            lab.set_ha("right")
    fig.suptitle("Under heavy replay + injection attack (3,000 attempts of each, 10 ms apart)")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_attacks.png"), dpi=150); plt.close(fig)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--in", dest="folder", default="results")
    a = p.parse_args()
    fig_overhead(load(os.path.join(a.folder, "summary_overhead.csv")), a.folder)
    fig_attacks(load(os.path.join(a.folder, "summary_attacks.csv")), a.folder)
    print("Wrote fig_overhead.png and fig_attacks.png in", a.folder)


if __name__ == "__main__":
    main()
