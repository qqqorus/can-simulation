"""Scheme 3: CuMAC-style cumulative MAC (an ADAPTATION, not a reproduction).

Inspired by Li, Kumar, Park & Yang, "Cumulative Message Authentication Codes
for Resource-Constrained IoT Networks" (IEEE IoT Journal, 2021): a full-size
MAC is never sent. Only short segments are sent, spread over several later
messages (aggregation), and the receiver builds up the MAC's strength by
collecting and checking them (accumulation).

Our adaptation (the exact systematic encoding of the paper is NOT reproduced):

  * For command with counter c the TC computes a full 128-bit MAC M_c over
    (CAN ID, payload, counter). It is cut into segments of s bytes:
    seg_0, seg_1, ... (seg_j = bytes j*s .. (j+1)*s of M_c).
  * The authentication frame after command c carries
        counter (2 bytes) + seg_0(M_c) (s bytes, "systematic" part, in the clear)
                          + parity (s bytes) = seg_1(M_{c-1}) XOR seg_2(M_{c-2})
                                               XOR ... XOR seg_{L-1}(M_{c-L+1})
    L is the accumulation depth (L * s <= 16 bytes). With L = 1 there is no
    parity part. Each MAC is therefore spread over L frames: its first segment
    in its own frame, the others folded into the next L-1 frames' parity.
    The frame is 2 + 2s bytes long (2 + s if L = 1).
  * Receiver, per authentication frame: tries each pending command as message
    c and compares seg_0 with its own MAC of that command.
      - match -> "immediate" acceptance, strength 8*s bits (this is when the
        implement would act on the command in real time).
      - it then rebuilds the parity from the MACs of the previous L-1 messages
        it already bound; if it matches, one more segment of each of those
        messages is confirmed (+8*s bits each).
      - after L confirmed segments (8*s*L bits) a command is "fully verified".

Because seg_0 is in the clear, a broken chain (lost, forged or replayed frame)
only delays full verification; it never blocks immediate acceptance.

Consequences you can measure: immediate strength is low (8*s bits) while full
strength arrives later (about L-1 further commands) and costs 8*s*L bits for
2*s bytes of tag per command. A forged command that slips through the
immediate check never reaches full verification, because later parity checks
fail for it.

Simplifications: no frame loss, counters do not wrap within a run,
placeholder PGNs. The XOR/parity encoding is our own choice.
"""
import hashlib
import hmac
import struct

from sim import Frame
from nodes import TaskController, Implement
import iso11783 as iso
from secure import PGN_AUTH, COUNTER_BYTES

MAC_BYTES = 16


def full_mac(key, can_id, data, counter, alg="hmac"):
    msg = struct.pack(">IH", can_id, counter) + data
    if alg == "hmac":
        return hmac.new(key, msg, hashlib.sha256).digest()[:MAC_BYTES]
    if alg == "cmac":
        from cryptography.hazmat.primitives.cmac import CMAC
        from cryptography.hazmat.primitives.ciphers import algorithms
        c = CMAC(algorithms.AES(key))
        c.update(msg)
        return c.finalize()[:MAC_BYTES]
    raise ValueError("alg must be 'hmac' or 'cmac'")


def segment(mac, j, s):
    return mac[j * s:(j + 1) * s]


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def parity(macs, s):
    """macs[j-1] = M_{c-j} for j = 1..L-1 (None before the session start)."""
    p = bytes(s)
    for j, m in enumerate(macs, start=1):
        if m is not None:
            p = xor_bytes(p, segment(m, j, s))
    return p


def tag_len(s, depth):
    return s if depth == 1 else 2 * s


def build_tag(m, prev, s, depth):
    return segment(m, 0, s) + (parity(prev, s) if depth > 1 else b"")


class CuMACTaskController(TaskController):
    def __init__(self, name, period_s, n_elements, rng, key, tag_bytes, depth,
                 alg="hmac", jitter_s=0.0):
        super().__init__(name, period_s, n_elements, rng, jitter_s)
        self.key, self.tag_bytes, self.depth, self.alg = key, tag_bytes, depth, alg
        self.counter = 0
        self.recent = []                     # [M_{c-1}, M_{c-2}, ...] newest first

    def _tick(self):
        cmd_id = iso.make_id(3, iso.PGN_PROCESS_DATA, iso.SA_TC, iso.SA_IMPLEMENT)
        auth_id = iso.make_id(3, PGN_AUTH, iso.SA_TC, iso.SA_IMPLEMENT)
        for element in range(self.n_elements):
            value = self.rng.randrange(0, 10_000)
            payload = iso.process_data_payload(3, element, self.DDI_SETPOINT_RATE, value)
            counter = self.counter & 0xFFFF
            m = full_mac(self.key, cmd_id, payload, counter, self.alg)
            prev = self.recent[:self.depth - 1]
            prev += [None] * (self.depth - 1 - len(prev))
            tag = build_tag(m, prev, self.tag_bytes, self.depth)
            self.recent = ([m] + self.recent)[:self.depth - 1]
            self.sim.send(Frame(cmd_id, payload, self.name, kind="process_data",
                                meta={"seq": self.seq, "element": element,
                                      "value": value, "origin": "legit"}))
            self.sim.send(Frame(auth_id, counter.to_bytes(2, "big") + tag, self.name,
                                kind="auth", meta={"origin": "legit"}))
            self.counter += 1
            self.seq += 1
        j = self.rng.uniform(-self.jitter, self.jitter) if self.jitter else 0.0
        self.sim.schedule(self.sim.now + self.period + j, self._tick)


class CuMACImplement(Implement):
    def __init__(self, name, key, tag_bytes, depth, window=32, timeout_s=0.05,
                 alg="hmac", max_pending=64):
        super().__init__(name)
        self.key, self.tag_bytes, self.depth = key, tag_bytes, depth
        self.window, self.timeout, self.alg = window, timeout_s, alg
        self.max_pending = max_pending
        self.last_counter = 0xFFFF
        self.pending = []
        self.hist = {}                       # counter -> dict(mac, cmd, segs, done)
        self.mac_ops = 0
        self.verify_latency = []             # immediate: (origin, request -> accepted)
        self.full_latency = []               # full strength: (origin, request -> verified)
        self.accepted_full = []              # origins of fully verified commands
        self.rejected_counter = 0
        self.rejected_tag = 0
        self.expired = {"legit": 0, "replay": 0, "injection": 0}

    def on_frame(self, frame):
        self._prune(frame.t_end)
        if frame.kind == "process_data":
            self.pending.append(frame)
            if len(self.pending) > self.max_pending:
                self._expire(self.pending.pop(0))
        elif frame.kind == "auth":
            self._verify(frame)

    def _expire(self, cmd):
        o = cmd.meta.get("origin", "legit")
        self.expired[o] = self.expired.get(o, 0) + 1

    def _prune(self, now):
        keep = []
        for cmd in self.pending:
            if now - cmd.t_end > self.timeout:
                self._expire(cmd)
            else:
                keep.append(cmd)
        self.pending = keep

    def _verify(self, auth):
        s, L = self.tag_bytes, self.depth
        if len(auth.data) != COUNTER_BYTES + tag_len(s, L):
            self.rejected_tag += 1
            return
        c = int.from_bytes(auth.data[:COUNTER_BYTES], "big")
        tag = auth.data[COUNTER_BYTES:]
        diff = (c - self.last_counter) & 0xFFFF
        if not (1 <= diff <= self.window):
            self.rejected_counter += 1
            return
        for cmd in self.pending:
            m = full_mac(self.key, cmd.can_id, cmd.data, c, self.alg)
            self.mac_ops += 1
            if not hmac.compare_digest(segment(m, 0, s), tag[:s]):
                continue
            origin = cmd.meta.get("origin", "legit")
            self.accepted.append((auth.t_end, iso.parse_process_data(cmd.data), origin))
            self.verify_latency.append((origin, auth.t_end - cmd.t_request))
            self.pending.remove(cmd)
            self.last_counter = c
            # accumulation: check the parity against the already-bound predecessors
            if L > 1:
                prev, known = [], True
                for j in range(1, L):
                    k = c - j
                    if k < 0:
                        prev.append(None)
                    elif k in self.hist:
                        prev.append(self.hist[k]["mac"])
                    else:
                        known = False
                        break
                if known and hmac.compare_digest(parity(prev, s), tag[s:]):
                    for j in range(1, L):
                        e = self.hist.get(c - j)
                        if e and not e["done"]:
                            e["segs"] += 1
                            if e["segs"] >= L:
                                e["done"] = True
                                self._full(e, auth.t_end)
            self.hist[c] = {"mac": m, "cmd": cmd, "segs": 1, "done": L == 1}
            if L == 1:
                self._full(self.hist[c], auth.t_end)
            for old in [k for k in self.hist if k < c - 2 * L]:
                del self.hist[old]
            return
        self.rejected_tag += 1

    def _full(self, entry, t):
        o = entry["cmd"].meta.get("origin", "legit")
        self.accepted_full.append(o)
        self.full_latency.append((o, t - entry["cmd"].t_request))
