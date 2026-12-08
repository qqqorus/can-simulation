"""Baseline run: unprotected ISO 11783-style traffic (no authentication)."""
import argparse, csv, os, random, statistics
from sim import Simulator, bus_load, latencies
from nodes import PeriodicSender, TaskController, Implement
import iso11783 as iso


def build(args):
    rng = random.Random(args.seed)
    sim = Simulator(stuffing=args.stuffing)
    tc = TaskController("TC", period_s=1 / args.cmd_rate_hz,
                        n_elements=args.elements, rng=rng,
                        jitter_s=args.jitter_ms / 1000)
    impl = Implement("IMPL")
    sim.add_node(tc)
    sim.add_node(impl)
    for i in range(args.bg_senders):   # background devices
        pgn = iso.PGN_GROUND_SPEED if i % 2 == 0 else iso.PGN_WHEEL_SPEED
        cid = iso.make_id(6, pgn, 0x10 + i)
        sim.add_node(PeriodicSender(f"BG{i}", cid, args.bg_period_ms / 1000, rng,
                                    offset_s=rng.random() * args.bg_period_ms / 1000,
                                    jitter_s=args.jitter_ms / 1000))
    return sim, impl


def summarise(sim, duration, impl):
    print(f"Frames on bus        : {len(sim.log)}")
    print(f"Bus load             : {bus_load(sim.log, duration) * 100:.2f} %")
    for kind in ("process_data", "background"):
        lat = latencies(sim.log, kind)
        if lat:
            lat_ms = sorted(x * 1000 for x in lat)
            p95 = lat_ms[int(0.95 * (len(lat_ms) - 1))]
            print(f"{kind:13s} latency: mean {statistics.mean(lat_ms):.3f} ms | "
                  f"p95 {p95:.3f} ms | max {lat_ms[-1]:.3f} ms  (n={len(lat_ms)})")
    print(f"Implement accepted   : {len(impl.accepted)} process-data commands")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--duration", type=float, default=60.0, help="simulated seconds")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--cmd-rate-hz", type=float, default=10.0)
    p.add_argument("--elements", type=int, default=6, help="process-data elements per cycle")
    p.add_argument("--bg-senders", type=int, default=6)
    p.add_argument("--bg-period-ms", type=float, default=100.0)
    p.add_argument("--jitter-ms", type=float, default=0.0,
                   help="random +/- jitter on each send period (0 = perfectly periodic)")
    p.add_argument("--stuffing", choices=["worst", "none"], default="worst")
    p.add_argument("--out", default="results/baseline_frames.csv")
    args = p.parse_args()

    sim, impl = build(args)
    sim.run(until=args.duration)
    summarise(sim, args.duration, impl)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sender", "kind", "can_id_hex", "t_request", "t_start", "t_end", "data_hex"])
        for fr in sim.log:
            w.writerow([fr.sender, fr.kind, f"{fr.can_id:08X}", f"{fr.t_request:.6f}",
                        f"{fr.t_start:.6f}", f"{fr.t_end:.6f}", fr.data.hex()])
    print(f"Frame log written to {args.out}")


if __name__ == "__main__":
    main()
