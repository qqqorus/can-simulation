"""Replay / injection attacks against the UNPROTECTED baseline.

Expected result: attack success rate of 100 % - the implement has no way to
tell forged or replayed frames from legitimate ones. This is the reference
that the authentication schemes are compared against.
"""
import argparse
import random
from sim import Simulator, bus_load
from nodes import PeriodicSender, TaskController, Implement
from attacks import ReplayAttacker, InjectionAttacker
import iso11783 as iso


def run(args):
    rng = random.Random(args.seed)
    sim = Simulator(stuffing=args.stuffing)
    jitter = args.jitter_ms / 1000
    sim.add_node(TaskController("TC", 1 / args.cmd_rate_hz, args.elements, rng, jitter))
    impl = Implement("IMPL")
    sim.add_node(impl)
    for i in range(args.bg_senders):
        pgn = iso.PGN_GROUND_SPEED if i % 2 == 0 else iso.PGN_WHEEL_SPEED
        sim.add_node(PeriodicSender(f"BG{i}", iso.make_id(6, pgn, 0x10 + i),
                                    args.bg_period_ms / 1000, rng,
                                    offset_s=rng.random() * args.bg_period_ms / 1000,
                                    jitter_s=jitter))
    attackers = []
    period = args.attack_period_ms / 1000
    if args.attack in ("replay", "both"):
        a = ReplayAttacker("ATT_R", 0.0, args.record_s, args.attack_start,
                           period, args.attack_count)
        attackers.append(a); sim.add_node(a)
    if args.attack in ("injection", "both"):
        a = InjectionAttacker("ATT_I", args.attack_start, period, args.attack_count)
        attackers.append(a); sim.add_node(a)
    sim.run(until=args.duration)
    return sim, impl


def report(sim, impl, args):
    sent = {"replay": 0, "injection": 0}
    for f in sim.log:
        o = f.meta.get("origin")
        if o in sent:
            sent[o] += 1
    accepted = {"replay": 0, "injection": 0}
    for _, _, origin in impl.accepted:
        if origin in accepted:
            accepted[origin] += 1
    print(f"Bus load             : {bus_load(sim.log, args.duration) * 100:.2f} %")
    for kind in ("replay", "injection"):
        if sent[kind]:
            print(f"{kind:9s}: {accepted[kind]}/{sent[kind]} frames accepted "
                  f"-> attack success {100 * accepted[kind] / sent[kind]:.1f} %")
    if not any(sent.values()):
        print("No attack frames were sent.")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--attack", choices=["none", "replay", "injection", "both"],
                   default="both")
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--cmd-rate-hz", type=float, default=10.0)
    p.add_argument("--elements", type=int, default=6)
    p.add_argument("--bg-senders", type=int, default=6)
    p.add_argument("--bg-period-ms", type=float, default=100.0)
    p.add_argument("--jitter-ms", type=float, default=0.0)
    p.add_argument("--stuffing", choices=["worst", "none"], default="worst")
    p.add_argument("--attack-start", type=float, default=20.0, help="seconds")
    p.add_argument("--attack-period-ms", type=float, default=100.0)
    p.add_argument("--attack-count", type=int, default=100)
    p.add_argument("--record-s", type=float, default=10.0,
                   help="replay attacker records legitimate frames for this long")
    args = p.parse_args()
    sim, impl = run(args)
    report(sim, impl, args)


if __name__ == "__main__":
    main()
