"""Scheme 1 (counter + truncated MAC in a second frame) with optional attacks."""
import argparse
import random
import statistics
from sim import Simulator, bus_load
from nodes import PeriodicSender
from secure import SecureTaskController, AuthImplement, MAX_TAG_BYTES
from attacks import ReplayAttacker, ForgingInjector
import iso11783 as iso


def run(args):
    rng = random.Random(args.seed)
    key = bytes(rng.randrange(256) for _ in range(16))   # shared session key
    sim = Simulator(stuffing=args.stuffing)
    jitter = args.jitter_ms / 1000
    sim.add_node(SecureTaskController("TC", 1 / args.cmd_rate_hz, args.elements, rng,
                                      key, args.tag_bytes, args.mac, jitter))
    impl = AuthImplement("IMPL", key, args.tag_bytes, args.window,
                         args.timeout_ms / 1000, args.mac)
    sim.add_node(impl)
    for i in range(args.bg_senders):
        pgn = iso.PGN_GROUND_SPEED if i % 2 == 0 else iso.PGN_WHEEL_SPEED
        sim.add_node(PeriodicSender(f"BG{i}", iso.make_id(6, pgn, 0x10 + i),
                                    args.bg_period_ms / 1000, rng,
                                    offset_s=rng.random() * args.bg_period_ms / 1000,
                                    jitter_s=jitter))
    period = args.attack_period_ms / 1000
    if args.attack in ("replay", "both"):
        sim.add_node(ReplayAttacker("ATT_R", 0.0, args.record_s, args.attack_start,
                                    period, args.attack_count))
    if args.attack in ("injection", "both"):
        sim.add_node(ForgingInjector("ATT_I", args.attack_start, period,
                                     args.attack_count, args.tag_bytes, rng,
                                     ahead=args.forge_ahead))
    sim.run(until=args.duration)
    return sim, impl


def report(sim, impl, args):
    cmds = [f for f in sim.log if f.kind == "process_data"]
    legit_sent = sum(1 for f in cmds if f.meta.get("origin") == "legit")
    sent = {o: sum(1 for f in cmds if f.meta.get("origin") == o)
            for o in ("replay", "injection")}
    acc = {o: sum(1 for _, _, org in impl.accepted if org == o)
           for o in ("legit", "replay", "injection")}
    lat = sorted(1000 * s for o, s in impl.verify_latency if o == "legit")

    print(f"Scheme 1 | tag = {args.tag_bytes} byte(s) = {8 * args.tag_bytes} bits | "
          f"MAC = {args.mac} | window = {args.window}")
    print(f"Bus load                 : {bus_load(sim.log, args.duration) * 100:.2f} %")
    print(f"Frames on bus            : {len(sim.log)}")
    print(f"Legitimate commands      : {acc['legit']}/{legit_sent} accepted "
          f"(false rejection {100 * (1 - acc['legit'] / legit_sent):.2f} %)")
    if lat:
        p95 = lat[int(0.95 * (len(lat) - 1))]
        print(f"Request->verified latency: mean {statistics.mean(lat):.3f} ms | "
              f"p95 {p95:.3f} ms | max {lat[-1]:.3f} ms")
    for kind in ("replay", "injection"):
        if sent[kind]:
            print(f"{kind:9s} attack          : {acc[kind]}/{sent[kind]} accepted "
                  f"-> success {100 * acc[kind] / sent[kind]:.2f} %")
    print(f"Receiver rejections      : bad counter {impl.rejected_counter}, "
          f"bad tag {impl.rejected_tag}, expired (legit/replay/injection) "
          f"{impl.expired['legit']}/{impl.expired['replay']}/{impl.expired['injection']}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tag-bytes", type=int, default=4, choices=range(1, MAX_TAG_BYTES + 1))
    p.add_argument("--mac", choices=["hmac", "cmac"], default="hmac")
    p.add_argument("--window", type=int, default=32, help="counter acceptance window")
    p.add_argument("--timeout-ms", type=float, default=50.0,
                   help="how long the implement waits for a command's tag")
    p.add_argument("--attack", choices=["none", "replay", "injection", "both"], default="none")
    p.add_argument("--attack-start", type=float, default=20.0)
    p.add_argument("--attack-period-ms", type=float, default=100.0)
    p.add_argument("--attack-count", type=int, default=100)
    p.add_argument("--record-s", type=float, default=10.0)
    p.add_argument("--forge-ahead", type=int, default=10,
                   help="injector's counter = last seen counter + this value")
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--cmd-rate-hz", type=float, default=10.0)
    p.add_argument("--elements", type=int, default=6)
    p.add_argument("--bg-senders", type=int, default=6)
    p.add_argument("--bg-period-ms", type=float, default=100.0)
    p.add_argument("--jitter-ms", type=float, default=0.0)
    p.add_argument("--stuffing", choices=["worst", "none"], default="worst")
    args = p.parse_args()
    sim, impl = run(args)
    report(sim, impl, args)


if __name__ == "__main__":
    main()
