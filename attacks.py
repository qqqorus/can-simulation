"""Attacker nodes for the unprotected baseline.

Both attackers have ordinary access to the bus (a compromised or rogue node).
They need no key: on a plain ISO 11783 / CAN bus nothing authenticates the
sender, so a frame with the right ID and payload is accepted.

The forged setpoint value (1,000,000) is deliberately outside the range the TC
uses (0-9,999) so that a forged command can never be bit-identical to a
legitimate one; otherwise an "accepted" forgery could be a harmless coincidence.

Frames they send carry meta["origin"] = "replay" or "injection". This label is
GROUND TRUTH used only to compute attack success; the implement never reads it
to make decisions.
"""
from sim import Node, Frame
import iso11783 as iso


class ReplayAttacker(Node):
    """Records legitimate TC process-data frames, then resends them unchanged."""
    def __init__(self, name, record_from, record_until, replay_start,
                 period_s, count):
        super().__init__(name)
        self.record_from, self.record_until = record_from, record_until
        self.replay_start, self.period, self.count = replay_start, period_s, count
        self.buffer = []
        self.sent = 0

    def on_frame(self, frame):
        if (frame.kind in ("process_data", "auth")
                and frame.meta.get("origin") == "legit"
                and self.record_from <= frame.t_end < self.record_until):
            self.buffer.append((frame.can_id, frame.data, frame.kind))

    def start(self):
        self.sim.schedule(self.replay_start, self._replay)

    def _replay(self):
        if not self.buffer or self.sent >= self.count:
            return
        can_id, data, kind = self.buffer[self.sent % len(self.buffer)]
        self.sim.send(Frame(can_id, data, self.name, kind=kind,
                            meta={"origin": "replay"}))
        self.sent += 1
        self.sim.schedule(self.sim.now + self.period, self._replay)


class InjectionAttacker(Node):
    """Forges process-data commands using the TC's identifier."""
    def __init__(self, name, start_time, period_s, count, forged_value=1_000_000,
                 element=0):
        super().__init__(name)
        self.start_time, self.period, self.count = start_time, period_s, count
        self.forged_value, self.element = forged_value, element
        self.sent = 0

    def start(self):
        self.sim.schedule(self.start_time, self._inject)

    def _inject(self):
        if self.sent >= self.count:
            return
        payload = iso.process_data_payload(command=3, element=self.element,
                                           ddi=1, value=self.forged_value)
        can_id = iso.make_id(3, iso.PGN_PROCESS_DATA, iso.SA_TC, iso.SA_IMPLEMENT)
        self.sim.send(Frame(can_id, payload, self.name, kind="process_data",
                            meta={"origin": "injection"}))
        self.sent += 1
        self.sim.schedule(self.sim.now + self.period, self._inject)


class ForgingInjector(Node):
    """Injection attack against the authenticated scheme.

    Sends a forged command followed by an authentication frame carrying a
    GUESSED tag. The attacker does not have the session key. It watches the
    bus, takes the latest authentication counter it has seen and uses a counter
    `ahead` steps further on, so the counter check passes and the tag is the
    only remaining barrier (success probability about 2^(-8 * tag_bytes)).
    """
    def __init__(self, name, start_time, period_s, count, tag_bytes, rng,
                 ahead=10, forged_value=1_000_000, element=0):
        super().__init__(name)
        self.start_time, self.period, self.count = start_time, period_s, count
        self.tag_bytes, self.rng, self.ahead = tag_bytes, rng, ahead
        self.forged_value, self.element = forged_value, element
        self.last_counter = 0
        self.sent = 0

    def on_frame(self, frame):
        if frame.kind == "auth" and frame.meta.get("origin") == "legit":
            self.last_counter = int.from_bytes(frame.data[:2], "big")

    def start(self):
        self.sim.schedule(self.start_time, self._inject)

    def _inject(self):
        if self.sent >= self.count:
            return
        payload = iso.process_data_payload(command=3, element=self.element,
                                           ddi=1, value=self.forged_value)
        cmd_id = iso.make_id(3, iso.PGN_PROCESS_DATA, iso.SA_TC, iso.SA_IMPLEMENT)
        counter = (self.last_counter + self.ahead) & 0xFFFF
        guess = bytes(self.rng.randrange(256) for _ in range(self.tag_bytes))
        auth_id = iso.make_id(3, 0xEF00, iso.SA_TC, iso.SA_IMPLEMENT)
        self.sim.send(Frame(cmd_id, payload, self.name, kind="process_data",
                            meta={"origin": "injection"}))
        self.sim.send(Frame(auth_id, counter.to_bytes(2, "big") + guess, self.name,
                            kind="auth", meta={"origin": "injection"}))
        self.sent += 1
        self.sim.schedule(self.sim.now + self.period, self._inject)
