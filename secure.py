"""Scheme 1: per-message authentication frame (counter + truncated tag).

For every process-data command the Task Controller (TC) also sends a SECOND
frame on the bus carrying:
    bytes 0-1 : 16-bit message counter (freshness, stops replay)
    bytes 2.. : truncated MAC tag (tag_bytes long, 1..6)
The tag is computed over (CAN ID, 8-byte payload, counter) with a session key
that TC and implement already share (assumed established earlier, e.g. during
a headland turn as in Brodie & Oksanen, 2025). The authentication frame uses
DLC = 2 + tag_bytes, so a shorter tag also means a shorter frame.

The implement holds each command until a valid authentication frame arrives.
It accepts a command only if (a) the counter is ahead of the last accepted
counter by 1..window (16-bit wrap-around handled) and (b) the tag matches.
Commands without a valid tag expire after timeout_s and are discarded.
"""
import hashlib
import hmac
import struct

from sim import Frame
from nodes import TaskController, Implement
import iso11783 as iso

PGN_AUTH = 0xEF00        # proprietary PGN used for authentication frames (placeholder)
COUNTER_BYTES = 2
MAX_TAG_BYTES = 8 - COUNTER_BYTES


def make_tag(key, can_id, data, counter, tag_bytes, alg="hmac"):
    msg = struct.pack(">IH", can_id, counter) + data
    if alg == "hmac":                      # stdlib, no extra packages
        return hmac.new(key, msg, hashlib.sha256).digest()[:tag_bytes]
    if alg == "cmac":                      # AES-CMAC, needs `pip install cryptography`
        from cryptography.hazmat.primitives.cmac import CMAC
        from cryptography.hazmat.primitives.ciphers import algorithms
        c = CMAC(algorithms.AES(key))
        c.update(msg)
        return c.finalize()[:tag_bytes]
    raise ValueError("alg must be 'hmac' or 'cmac'")


class SecureTaskController(TaskController):
    def __init__(self, name, period_s, n_elements, rng, key, tag_bytes,
                 alg="hmac", jitter_s=0.0):
        super().__init__(name, period_s, n_elements, rng, jitter_s)
        self.key, self.tag_bytes, self.alg = key, tag_bytes, alg
        self.counter = 0

    def _tick(self):
        cmd_id = iso.make_id(3, iso.PGN_PROCESS_DATA, iso.SA_TC, iso.SA_IMPLEMENT)
        auth_id = iso.make_id(3, PGN_AUTH, iso.SA_TC, iso.SA_IMPLEMENT)
        for element in range(self.n_elements):
            value = self.rng.randrange(0, 10_000)
            payload = iso.process_data_payload(3, element, self.DDI_SETPOINT_RATE, value)
            counter = self.counter & 0xFFFF
            tag = make_tag(self.key, cmd_id, payload, counter, self.tag_bytes, self.alg)
            self.sim.send(Frame(cmd_id, payload, self.name, kind="process_data",
                                meta={"seq": self.seq, "element": element,
                                      "value": value, "origin": "legit"}))
            self.sim.send(Frame(auth_id, counter.to_bytes(2, "big") + tag, self.name,
                                kind="auth", meta={"origin": "legit"}))
            self.counter += 1
            self.seq += 1
        j = self.rng.uniform(-self.jitter, self.jitter) if self.jitter else 0.0
        self.sim.schedule(self.sim.now + self.period + j, self._tick)


class AuthImplement(Implement):
    def __init__(self, name, key, tag_bytes, window=32, timeout_s=0.05,
                 alg="hmac", max_pending=64):
        super().__init__(name)
        self.key, self.tag_bytes, self.window = key, tag_bytes, window
        self.timeout, self.alg, self.max_pending = timeout_s, alg, max_pending
        self.last_counter = 0xFFFF           # so that the first counter (0) is "next"
        self.pending = []
        self.verify_latency = []             # (origin, request -> accepted, seconds)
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
        if len(auth.data) != COUNTER_BYTES + self.tag_bytes:
            self.rejected_tag += 1
            return
        counter = int.from_bytes(auth.data[:COUNTER_BYTES], "big")
        tag = auth.data[COUNTER_BYTES:]
        diff = (counter - self.last_counter) & 0xFFFF
        if not (1 <= diff <= self.window):
            self.rejected_counter += 1       # stale (replay) or too far ahead
            return
        for cmd in self.pending:
            expected = make_tag(self.key, cmd.can_id, cmd.data, counter,
                                self.tag_bytes, self.alg)
            if hmac.compare_digest(expected, tag):
                origin = cmd.meta.get("origin", "legit")
                self.accepted.append((auth.t_end, iso.parse_process_data(cmd.data), origin))
                self.verify_latency.append((origin, auth.t_end - cmd.t_request))
                self.last_counter = counter
                self.pending.remove(cmd)
                return
        self.rejected_tag += 1
