"""Unit tests for linux.fish carving logic on synthetic memory.

Run: python3 -m pytest tests/  (or python3 tests/test_carving.py)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import fish as P  # noqa: E402

BASE = 0x5555_0000_0000
TS = 1_793_000_000  # 2026-10-26


def q(*vals):
    return b"".join(struct.pack("<Q", v & 0xFFFF_FFFF_FFFF_FFFF) for v in vals)


def u32(s):
    return s.encode("utf-32-le")


class Heap:
    """A tiny bump allocator producing glibc-like 16-byte aligned chunks."""

    def __init__(self, base=BASE, size=0x4000):
        self.base = base
        self.buf = bytearray(size)
        self.top = 0x10

    def alloc(self, data: bytes) -> int:
        size = (len(data) + 8 + 15) & ~15
        struct.pack_into("<Q", self.buf, self.top, size | 1)  # chunk header
        addr = self.top + 8
        if addr % 16:
            addr += 8
            self.top += 8
        self.buf[addr : addr + len(data)] = data
        self.top = addr + len(data) + 8
        self.top = (self.top + 15) & ~15
        return self.base + addr

    def put(self, off: int, data: bytes) -> int:
        self.buf[off : off + len(data)] = data
        return self.base + off

    def region(self, name="[heap]"):
        return P.Region(self.base, bytes(self.buf), name)


# --- history file records -------------------------------------------------

def test_yaml_records_fish3_and_fish4_formats():
    text = (
        b"junk\x00\x00- cmd: echo one\n  when: 1793000000\n"
        b"- cmd: ls /etc\n  when: 1793000005\n  added_when: 1793000001\n  paths:\n    - /etc\n"
        b"- cmd: echo a\\\\b\\nline2\n  when: 1793000010\n"
    )
    recs = list(P.carve_yaml_records(P.Region(0x1000, text, "/home/u/.local/share/fish/fish_history")))
    assert [r.command for r in recs] == ["echo one", "ls /etc", "echo a\\b\nline2"]
    assert [r.timestamp for r in recs] == [1793000000, 1793000005, 1793000010]
    assert recs[1].paths == ("/etc",)
    assert recs[0].address == 0x1000 + 6


def test_yaml_rejects_implausible_timestamp():
    recs = list(P.carve_yaml_records(P.Region(0, b"- cmd: x y\n  when: 12\n", "r")))
    assert recs[0].timestamp is None


# --- fish 3.x (C++) items ---------------------------------------------------

def fish3_item(heap, off, cmd, ts, ident):
    """history_item_t at heap offset `off` (10 qwords)."""
    self_addr = heap.base + off
    if len(cmd) <= 3:  # libstdc++ short-string optimisation
        local = u32(cmd).ljust(16, b"\x00")
        body = q(self_addr + 16, len(cmd)) + local
    else:
        p = heap.alloc(u32(cmd) + b"\x00\x00\x00\x00")
        body = q(p, len(cmd), len(cmd), 0)
    body += q(ts, 0, 0, 0, ident, 0)
    heap.put(off, body)


def test_fish3_items_including_short_string():
    h = Heap()
    fish3_item(h, 0x3000, "sudo dnf install -y nmap", TS, 1)
    fish3_item(h, 0x3050, "ls", TS + 5, 2)
    recs = sorted(P.carve_history_items([h.region()]), key=lambda r: r.timestamp)
    assert [(r.command, r.timestamp) for r in recs] == [
        ("sudo dnf install -y nmap", TS),
        ("ls", TS + 5),
    ]


# --- fish 4.x (Rust) items ----------------------------------------------------

def fish4_items(heap, off, cmds, layout="known"):
    """Back-to-back HistoryItems.

    known:     cap ptr len | vec(0,8,0) | ts1 ns1 ts2 ns2 | mode   (11 qwords)
    reordered: ts1 ns1 ts2 ns2 | cap ptr len | vec(0,8,0) | mode  (11 qwords)
    """
    for n, (cmd, ts) in enumerate(cmds):
        p = heap.alloc(u32(cmd))
        contents = q(len(cmd), p, len(cmd))
        vec = q(0, 8, 0)
        stamps = q(ts, 0x5555_0000_0000 | 123456, ts, 0x5555_0000_0000 | 123456)
        mode = q(1)
        if layout == "known":
            body = contents + vec + stamps + mode
        else:
            body = stamps + contents + vec + mode
        heap.put(off + n * 88, body)


def test_fish4_known_layout_gets_own_timestamps_not_neighbours():
    h = Heap()
    cmds = [("echo first", TS), ("echo second", TS + 60), ("echo third", TS + 120)]
    fish4_items(h, 0x3000, cmds)
    got = {r.command: r.timestamp for r in P.carve_history_items([h.region()])}
    assert got == dict(cmds)


def test_fish4_single_item_known_layout():
    h = Heap()
    fish4_items(h, 0x3000, [("whoami", TS)])
    got = [(r.command, r.timestamp) for r in P.carve_history_items([h.region()])]
    assert got == [("whoami", TS)]


def test_fish4_reordered_layout_learned_from_several_items():
    h = Heap()
    cmds = [("echo a1", TS), ("echo b2", TS + 60), ("echo c3", TS + 120), ("echo d4", TS + 180)]
    fish4_items(h, 0x3000, cmds, layout="reordered")
    got = {r.command: r.timestamp for r in P.carve_history_items([h.region()])}
    assert got == dict(cmds)


def test_lone_coincidence_with_unknown_layout_is_rejected():
    h = Heap()
    fish4_items(h, 0x3000, [("echo lonely", TS)], layout="reordered")
    assert list(P.carve_history_items([h.region()])) == []


def test_string_without_item_structure_is_ignored():
    h = Heap()
    p = h.alloc(u32("rm -rf /tmp/evidence"))
    h.put(0x3000, q(p, 20, 0, 0, 0, 0))  # pointer + length, no timestamps
    assert list(P.carve_history_items([h.region()])) == []


def test_utf32_scanner_not_fooled_by_misaligned_match():
    # "\x00s\x00\x00..." would match the BMP alternatives one byte early.
    data = b"\x00" * 7 + b"A" + b"\x00" * 8 + u32("sudo id") + b"\x00" * 8
    found = P.find_utf32_strings([P.Region(0x10000, data, "x")])
    assert 0x10000 + 16 in found and found[0x10000 + 16][1] == 7


# --- merging ------------------------------------------------------------------

def test_merge_within_tolerance_and_untimed():
    R = P.Record
    recs = [
        R(1, "ls", TS, "item", "[heap]"),
        R(2, "ls", TS + 1, "yaml", "/x/fish_history"),
        R(3, "ls", TS + 600, "yaml", "/x/fish_history"),
        R(4, "pwd", None, "yaml", "[heap]"),
        R(5, "pwd", TS + 9, "item", "[heap]"),
    ]
    out = P.merge_records(recs)
    assert [(e["command"], e["timestamp"], sorted(e["techniques"])) for e in out] == [
        ("ls", TS + 1, ["item", "yaml"]),
        ("pwd", TS + 9, ["item", "yaml"]),
        ("ls", TS + 600, ["yaml"]),
    ]


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except AssertionError as e:
                failed += 1
                print(f"FAIL {name}: {e!r}")
    sys.exit(1 if failed else 0)
