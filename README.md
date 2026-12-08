# ISO 11783 CAN bus simulation (baseline)

Discrete-event simulation of a 250 kbit/s CAN 2.0B bus carrying ISO 11783-style
traffic between a Task Controller (TC) and an implement. Written for a research
project on lightweight message authentication. Python 3.9+; the baseline needs
no extra packages.

## Run

    python3 run_baseline.py                      # defaults: 60 s, seed 1
    python3 run_baseline.py --seed 2 --bg-senders 10
    python3 run_baseline.py --help               # all parameters

Output: a summary (frames, bus load, latency) and a frame log in
`results/baseline_frames.csv`.

## Files

- `sim.py`        - event kernel, bus model (timing + arbitration), metrics
- `iso11783.py`   - 29-bit ID and 8-byte process-data helpers
- `nodes.py`      - TC, implement and background-traffic nodes
- `attacks.py`    - replay and injection attacker nodes
- `run_baseline.py` - unprotected baseline experiment
- `run_attack_baseline.py` - attacks against the unprotected baseline
- `secure.py`     - scheme 1: counter + truncated MAC in a second frame (TC and implement)
- `run_scheme1.py` - scheme 1 experiment with optional replay / injection attacks
- (`secure.py` also holds scheme 2: one tag over N commands)
- `run_scheme2.py` - scheme 2 experiment with optional attacks
- `experiments.py` - sweeps schemes / tag lengths / batch sizes over many seeds, writes CSVs
- `plot_results.py` - figures from the summary CSVs (needs matplotlib)

    python3 run_attack_baseline.py               # replay + injection, expect 100 % success
    python3 run_attack_baseline.py --attack replay --jitter-ms 5 --seed 3

`--jitter-ms` adds random +/- variation to each send period. With the default
of 0 every sender is perfectly periodic, so results do not change between
seeds for the Task Controller and change only through background-sender
phase offsets. Use jitter (for example 5) for repeated runs so that seeds
produce genuinely different traffic.

Attack frames carry a ground-truth label (`meta["origin"]`) used only to
count attack success; the implement never uses it to decide anything.

## Scheme 1 (counter + truncated tag)

    python3 run_scheme1.py                                   # 4-byte tag, no attack
    python3 run_scheme1.py --attack both --tag-bytes 4
    python3 run_scheme1.py --tag-bytes 1 --attack injection --attack-count 3000 --attack-period-ms 10
    python3 run_scheme1.py --mac cmac                        # AES-CMAC (needs: pip install cryptography)

Design (see the docstring in `secure.py`): each command is followed by a second
frame carrying a 16-bit counter and a truncated tag (DLC = 2 + tag bytes, so a
shorter tag also shortens the frame). The implement holds each command until a
valid tag arrives, accepts only counters 1..window ahead of the last accepted
one, and discards commands whose tag does not arrive within the timeout.

Assumptions to state in the paper: a session key is already shared (as in
Brodie & Oksanen, 2025) and the counter restarts at 0 for each session; the
authentication PGN is a placeholder; the attacker does not know the key and
guesses tags; the injector uses a counter `--forge-ahead` steps beyond the last
one it has seen. Note that an accepted forgery with a far-ahead counter moves
the receiver's counter forward, so later legitimate frames can be rejected
(a counter-desynchronisation denial of service). Report this if you observe it.

## Scheme 2 (one tag over a batch of N commands)

    python3 run_scheme2.py --batch-size 6                    # 4-byte tag, N = 6
    python3 run_scheme2.py --batch-size 12 --attack both
    python3 run_scheme2.py --batch-size 6 --attack replay --resync

After every N commands the TC sends one frame with a batch counter and a
truncated tag over the whole batch. Bus overhead falls to about 1/N extra frames
per command, but a command is verified only when its batch's tag arrives.
`--batch-size 1` reproduces scheme 1's overhead (useful sanity check).

The implement checks the OLDEST N pending commands against each tag. Without
`--resync`, a single stray command (forged or replayed) misaligns the pairing
and every later batch fails (the model shows this: about 2/3 of commands rejected
when an attack starts at 20 s of 60 s). With `--resync` the receiver tries every
contiguous window of N pending commands, which recovers, but costs many more
MAC computations (`Receiver MAC computations`) and gives an attacker several
tag guesses per forged frame (with a 1-byte tag, forgery success rose from
about 0.2 % to about 13 %). Report both effects.

Pairing assumes in-order delivery (true in this lossless model). Batches of
N commands that span several 100 ms command cycles (N larger than --elements)
add up to (N / elements - 1) cycles of verification delay.

## Scheme 3: CuMAC-style cumulative MAC (`cumac.py`, `run_cumac.py`)

An adaptation inspired by Li, Kumar, Park & Yang (IEEE IoT Journal, 2021), NOT a reproduction
of their encoding. Full 128-bit MAC per command; the auth frame carries seg_0 of this MAC in the
clear plus an XOR parity of later segments of the previous L-1 MACs. Immediate strength is
8*s bits, full strength 8*s*L bits after L-1 further frames.

    python3 run_cumac.py --tag-bytes 1 --depth 4 --attack both

`experiments.py` and `plot_results.py` now include it (and `fig_cumac.png`). Plot and CSV labels
use readable names instead of "S1/S2".


## Experiments and figures

    python3 experiments.py --suite all --seeds 20      # about 1.5 minutes
    python3 plot_results.py --in results

Two suites: `overhead` (no attack; tag length 8-48 bits, batch size N = 3/6/12,
6 and 12 background senders) and `attacks` (3,000 replay + 3,000 injection
attempts, 10 ms apart, for 1-byte and 4-byte tags; scheme 2 with and without
`--resync`). Traffic jitter is on (5 ms) so that seeds give different traffic.
Bus load barely varies between seeds because the frame counts are fixed; latency
and attack outcomes do. Attack success is pooled over all seeds and given with a
Wilson 95 % interval; other metrics are mean with a t-based 95 % CI.
Output: raw_*.csv (one row per run), summary_*.csv, fig_overhead.png, fig_attacks.png.

Forged commands use a setpoint (1,000,000) outside the TC's range (0-9,999), so a
forgery can never be bit-identical to a legitimate command.

Observation to explain, not a bug: with a 1-byte tag, injection success in
scheme 1 (about 0.5 %) is above one guess at 2^-8 (0.39 %). The implement
matches each tag against every pending command, so every authentication frame,
including legitimate ones, is an extra chance for a stale or forged pending
command to match by luck. The same effect explains replay success of about
2.6 % at 1 byte, and the large increase with `--resync` (more windows tested
per tag).

## Validate against hand calculation

One 8-byte extended frame = 54 + 64 + 13 = 131 bits without stuffing
(0.524 ms at 250 kbit/s) and 160 bits with worst-case stuffing (0.640 ms).
Check: `python3 run_baseline.py --stuffing none --bg-senders 0 --elements 1
--duration 10` should give 0.52 % bus load (10 frames/s x 0.524 ms).

## What is and is not modelled

Modelled: frame transmission time, a single shared bus, ID-based arbitration,
simulated (deterministic) time, seeded randomness.
Not modelled: error frames, bus-off, physical-layer effects, frame loss,
real ECU processing time. State these limitations in the paper.

## Verify before citing

PGNs, source addresses, DDI values and the process-data field layout are
simplified placeholders; confirm them against ISO 11783-3/-10/-11 or the
isobus.net database. The frame-length formula follows Davis et al. (2007).

## Next steps

1. (done) Attacker nodes: replay and injection against the baseline.
2. (done) Scheme 1: counter + truncated tag in a second frame.
3. (done) Scheme 2: batched tag over N commands.
4. (done) Scheme 3: cumac
5. Experiment runner and plotting (pandas, matplotlib).