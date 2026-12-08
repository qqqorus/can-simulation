"""Attacker nodes for the unprotected baseline.

Both attackers have ordinary access to the bus (a compromised or rogue node).
They need no key: on a plain ISO 11783 / CAN bus nothing authenticates the
sender, so a frame with the right ID and payload is accepted.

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
        if (frame.kind == "process_data"
                and frame.meta.get("origin") == "legit"
                and self.record_from <= frame.t_end < self.record_until):
            self.buffer.append((frame.can_id, frame.data))

    def start(self):
        self.sim.schedule(self.replay_start, self._replay)

    def _replay(self):
        if not self.buffer or self.sent >= self.count:
            return
        can_id, data = self.buffer[self.sent % len(self.buffer)]
        self.sim.send(Frame(can_id, data, self.name, kind="process_data",
                            meta={"origin": "replay"}))
        self.sent += 1
        self.sim.schedule(self.sim.now + self.period, self._replay)


class InjectionAttacker(Node):
    """Forges process-data commands using the TC's identifier."""
    def __init__(self, name, start_time, period_s, count, forged_value=9999,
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
