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
- `run_baseline.py` - unprotected baseline experiment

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

1. Attacker node: replay and injection against the baseline.
2. Scheme 1: counter + truncated tag in a second frame.
3. Scheme 2: batched tag over N commands.
4. Experiment runner and plotting (pandas, matplotlib).
