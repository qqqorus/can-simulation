"""Discrete-event model of a 250 kbit/s CAN 2.0B (extended-ID) bus.

Time is SIMULATED, not wall-clock, so results are deterministic and do not
depend on your computer or VM load. The model includes:
  * frame transmission time from the frame's bit length (with optional
    worst-case bit stuffing),
  * a single shared bus (one frame at a time),
  * arbitration: when the bus becomes free, the pending frame with the
    lowest 29-bit ID wins.
It does NOT model error frames, bus-off, or physical-layer effects.
"""
import heapq
import itertools
from dataclasses import dataclass, field

BITRATE = 250_000  # ISO 11783 bus speed (bit/s)


def frame_bits(n_data_bytes: int, stuffing: str = "worst") -> int:
    """Bits on the wire for an extended-ID data frame.

    Formula follows Davis et al. (2007): g = 54 for extended frames,
    13 trailing bits (CRC delimiter, ACK, EOF, interframe space),
    and worst-case stuffing of floor((g + 8n - 1) / 4) bits.
    Check this against a CAN timing reference before citing exact values.
    """
    g = 54
    base = g + 8 * n_data_bytes + 13
    if stuffing == "worst":
        return base + (g + 8 * n_data_bytes - 1) // 4
    if stuffing == "none":
        return base
    raise ValueError("stuffing must be 'worst' or 'none'")


@dataclass
class Frame:
    can_id: int
    data: bytes
    sender: str
    kind: str = "data"          # label used for analysis, e.g. "process_data"
    meta: dict = field(default_factory=dict)
    t_request: float = None     # when the sender asked to transmit
    t_start: float = None       # when it won arbitration
    t_end: float = None         # when the last bit finished (delivery time)


class Node:
    """Base class for anything attached to the bus."""
    def __init__(self, name):
        self.name = name
        self.sim = None

    def attach(self, sim):
        self.sim = sim

    def start(self):
        pass

    def on_frame(self, frame):
        pass


class Simulator:
    def __init__(self, bitrate=BITRATE, stuffing="worst"):
        self.bitrate = bitrate
        self.stuffing = stuffing
        self.now = 0.0
        self.nodes = []
        self.log = []                 # every frame that completed transmission
        self._events = []
        self._seq = itertools.count()
        self._pending = []
        self._busy_until = 0.0
        self._arb_scheduled = False

    # ---- scheduling -------------------------------------------------
    def schedule(self, t, fn, *args):
        heapq.heappush(self._events, (t, next(self._seq), fn, args))

    def add_node(self, node):
        self.nodes.append(node)
        node.attach(self)

    # ---- bus --------------------------------------------------------
    def send(self, frame: Frame):
        frame.t_request = self.now
        self._pending.append(frame)
        if not self._arb_scheduled:
            self._arb_scheduled = True
            self.schedule(max(self.now, self._busy_until), self._arbitrate)

    def _arbitrate(self):
        self._arb_scheduled = False
        if not self._pending:
            return
        winner = min(self._pending, key=lambda f: (f.can_id, f.t_request))
        self._pending.remove(winner)
        winner.t_start = self.now
        duration = frame_bits(len(winner.data), self.stuffing) / self.bitrate
        winner.t_end = self.now + duration
        self._busy_until = winner.t_end
        self.schedule(winner.t_end, self._deliver, winner)

    def _deliver(self, frame: Frame):
        self.log.append(frame)
        for node in self.nodes:
            if node.name != frame.sender:
                node.on_frame(frame)
        if self._pending and not self._arb_scheduled:
            self._arb_scheduled = True
            self.schedule(self.now, self._arbitrate)

    # ---- run --------------------------------------------------------
    def run(self, until: float):
        for node in self.nodes:
            node.start()
        while self._events and self._events[0][0] <= until:
            t, _, fn, args = heapq.heappop(self._events)
            self.now = t
            fn(*args)
        self.now = until


# ---- metrics ----------------------------------------------------------
def bus_load(log, duration):
    """Fraction of time the bus was transmitting (0..1)."""
    return sum(f.t_end - f.t_start for f in log) / duration


def latencies(log, kind=None):
    """Request-to-delivery latency (s) for each frame, optionally by kind."""
    return [f.t_end - f.t_request for f in log if kind is None or f.kind == kind]
