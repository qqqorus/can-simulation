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
        self.mac_ops = 0                     # MAC computations done by the receiver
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
            self.mac_ops += 1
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


# =====================================================================
# Scheme 2: batched MAC - one tag frame covers N consecutive commands
# =====================================================================
"""
The TC sends commands as usual and, after every N commands, ONE extra frame:
    bytes 0-1 : 16-bit batch counter
    bytes 2.. : truncated MAC tag (tag_bytes long) over
                (batch counter, then CAN ID + payload of each of the N commands)
Bus overhead is about 1/N extra frames per command, but a command is only
verified when its batch's tag arrives, so verification delay grows with N.

The implement holds commands in arrival order. When a tag frame arrives with a
valid counter it checks the OLDEST N pending commands against the tag. If the
tag matches, all N are accepted. If not, the tag frame is rejected and the
pending commands are kept; stale commands expire after timeout_s. A forged or
replayed command that sits among the pending commands therefore makes the
legitimate batch fail verification until it expires - a known weakness of
batching, which this model lets you measure.
"""


def make_batch_tag(key, cmds, counter, tag_bytes, alg="hmac"):
    """cmds: list of (can_id, data) in order."""
    msg = struct.pack(">H", counter)
    for can_id, data in cmds:
        msg += struct.pack(">I", can_id) + data
    if alg == "hmac":
        return hmac.new(key, msg, hashlib.sha256).digest()[:tag_bytes]
    if alg == "cmac":
        from cryptography.hazmat.primitives.cmac import CMAC
        from cryptography.hazmat.primitives.ciphers import algorithms
        c = CMAC(algorithms.AES(key))
        c.update(msg)
        return c.finalize()[:tag_bytes]
    raise ValueError("alg must be 'hmac' or 'cmac'")


class SecureBatchTaskController(TaskController):
    def __init__(self, name, period_s, n_elements, rng, key, tag_bytes, batch_size,
                 alg="hmac", jitter_s=0.0):
        super().__init__(name, period_s, n_elements, rng, jitter_s)
        self.key, self.tag_bytes, self.alg = key, tag_bytes, alg
        self.batch_size = batch_size
        self.counter = 0
        self.batch = []                      # (can_id, payload) awaiting a tag

    def _tick(self):
        cmd_id = iso.make_id(3, iso.PGN_PROCESS_DATA, iso.SA_TC, iso.SA_IMPLEMENT)
        auth_id = iso.make_id(3, PGN_AUTH, iso.SA_TC, iso.SA_IMPLEMENT)
        for element in range(self.n_elements):
            value = self.rng.randrange(0, 10_000)
            payload = iso.process_data_payload(3, element, self.DDI_SETPOINT_RATE, value)
            self.sim.send(Frame(cmd_id, payload, self.name, kind="process_data",
                                meta={"seq": self.seq, "element": element,
                                      "value": value, "origin": "legit"}))
            self.seq += 1
            self.batch.append((cmd_id, payload))
            if len(self.batch) == self.batch_size:
                counter = self.counter & 0xFFFF
                tag = make_batch_tag(self.key, self.batch, counter,
                                     self.tag_bytes, self.alg)
                self.sim.send(Frame(auth_id, counter.to_bytes(2, "big") + tag,
                                    self.name, kind="auth", meta={"origin": "legit"}))
                self.counter += 1
                self.batch = []
        j = self.rng.uniform(-self.jitter, self.jitter) if self.jitter else 0.0
        self.sim.schedule(self.sim.now + self.period + j, self._tick)


class BatchImplement(Implement):
    def __init__(self, name, key, tag_bytes, batch_size, window=32,
                 timeout_s=0.25, alg="hmac", max_pending=256, resync=False):
        super().__init__(name)
        self.resync = resync        # try every contiguous window of N pending commands
        self.mac_ops = 0            # MAC computations done by the receiver (cost metric)
        self.key, self.tag_bytes, self.batch_size = key, tag_bytes, batch_size
        self.window, self.timeout, self.alg = window, timeout_s, alg
        self.max_pending = max_pending
        self.last_counter = 0xFFFF
        self.pending = []
        self.verify_latency = []             # (origin, request -> accepted, seconds)
        self.rejected_counter = 0
        self.rejected_tag = 0
        self.rejected_incomplete = 0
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
            self.rejected_counter += 1
            return
        if len(self.pending) < self.batch_size:
            self.rejected_incomplete += 1
            return
        n = self.batch_size
        starts = range(0, len(self.pending) - n + 1) if self.resync else [0]
        for s in starts:
            batch = self.pending[s:s + n]
            expected = make_batch_tag(self.key, [(c.can_id, c.data) for c in batch],
                                      counter, self.tag_bytes, self.alg)
            self.mac_ops += 1
            if hmac.compare_digest(expected, tag):
                for stale in self.pending[:s]:      # commands before the match
                    self._expire(stale)
                for cmd in batch:
                    origin = cmd.meta.get("origin", "legit")
                    self.accepted.append((auth.t_end, iso.parse_process_data(cmd.data), origin))
                    self.verify_latency.append((origin, auth.t_end - cmd.t_request))
                self.pending = self.pending[s + n:]
                self.last_counter = counter
                return
        self.rejected_tag += 1               # nothing matched; pending commands are kept
