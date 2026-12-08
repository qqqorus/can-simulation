import random
from sim import Node, Frame
import iso11783 as iso


class PeriodicSender(Node):
    """Generic background traffic (placeholder for other bus devices)."""
    def __init__(self, name, can_id, period_s, rng, payload_len=8, offset_s=0.0,
                 jitter_s=0.0):
        super().__init__(name)
        self.can_id, self.period, self.rng = can_id, period_s, rng
        self.payload_len, self.offset, self.jitter = payload_len, offset_s, jitter_s

    def start(self):
        self.sim.schedule(self.offset, self._tick)

    def _tick(self):
        data = bytes(self.rng.randrange(256) for _ in range(self.payload_len))
        self.sim.send(Frame(self.can_id, data, self.name, kind="background"))
        j = self.rng.uniform(-self.jitter, self.jitter) if self.jitter else 0.0
        self.sim.schedule(self.sim.now + self.period + j, self._tick)


class TaskController(Node):
    """Sends process-data commands (e.g. application rate setpoints) to the implement."""
    DDI_SETPOINT_RATE = 1   # placeholder DDI; check the ISO 11783-11 data dictionary

    def __init__(self, name, period_s, n_elements, rng, jitter_s=0.0):
        super().__init__(name)
        self.period, self.n_elements, self.rng = period_s, n_elements, rng
        self.jitter = jitter_s
        self.seq = 0

    def start(self):
        self.sim.schedule(0.0, self._tick)

    def _tick(self):
        for element in range(self.n_elements):
            value = self.rng.randrange(0, 10_000)   # simulated setpoint
            payload = iso.process_data_payload(
                command=3, element=element, ddi=self.DDI_SETPOINT_RATE, value=value)
            cid = iso.make_id(3, iso.PGN_PROCESS_DATA, iso.SA_TC, iso.SA_IMPLEMENT)
            self.sim.send(Frame(cid, payload, self.name, kind="process_data",
                                meta={"seq": self.seq, "element": element, "value": value,
                                      "origin": "legit"}))
            self.seq += 1
        j = self.rng.uniform(-self.jitter, self.jitter) if self.jitter else 0.0
        self.sim.schedule(self.sim.now + self.period + j, self._tick)


class Implement(Node):
    """Receives process-data commands and records what it accepted."""
    def __init__(self, name):
        super().__init__(name)
        self.accepted = []   # (time, parsed command, origin label)

    def on_frame(self, frame):
        if frame.kind == "process_data":
            self.accepted.append((frame.t_end, iso.parse_process_data(frame.data),
                                  frame.meta.get("origin", "legit")))
