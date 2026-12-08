"""Helpers for ISO 11783 (ISOBUS) 29-bit identifiers and process-data payloads.

VERIFY every field layout and PGN against the standard (ISO 11783-3 and -10)
or the isobus.net database before you describe them in your paper.
"""
import struct

PGN_PROCESS_DATA = 0xCB00   # TC <-> implement process data (PDU1, PS = destination)
PGN_GROUND_SPEED = 0xFE49   # example background message (PDU2, broadcast)
PGN_WHEEL_SPEED = 0xFE48    # example background message (PDU2, broadcast)

# Example source addresses (arbitrary values chosen for the simulation)
SA_TC = 0x26
SA_IMPLEMENT = 0x80
SA_TRACTOR = 0x00


def make_id(priority: int, pgn: int, sa: int, da: int = 0xFF) -> int:
    """Build a 29-bit identifier: priority(3) | reserved+DP(2) | PF(8) | PS(8) | SA(8)."""
    dp = (pgn >> 16) & 0x03
    pf = (pgn >> 8) & 0xFF
    ps = pgn & 0xFF
    if pf < 240:          # PDU1: PS field carries the destination address
        ps = da
    return (priority << 26) | (dp << 24) | (pf << 16) | (ps << 8) | sa


def process_data_payload(command: int, element: int, ddi: int, value: int) -> bytes:
    """8-byte process-data message.

    byte 0: command (low nibble) | element number low nibble (high nibble)
    byte 1: element number bits 4-11
    bytes 2-3: DDI (little endian)
    bytes 4-7: value (signed 32-bit, little endian)
    """
    b0 = (command & 0x0F) | ((element & 0x0F) << 4)
    b1 = (element >> 4) & 0xFF
    return struct.pack("<BBHi", b0, b1, ddi & 0xFFFF, value)


def parse_process_data(data: bytes):
    b0, b1, ddi, value = struct.unpack("<BBHi", data)
    return {"command": b0 & 0x0F, "element": (b0 >> 4) | (b1 << 4),
            "ddi": ddi, "value": value}
