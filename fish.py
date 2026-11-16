# Volatility 3 plugin: linux.fish
#
# Recovers fish shell ("friendly interactive shell") command history from the
# memory of running fish processes in a Linux memory image.
#
# Install: copy this file to  volatility3/framework/plugins/linux/fish.py
#      or: put it in <dir>/linux/fish.py and run  vol -p <dir> ...
# Usage:   vol -f fedora.lime linux.fish [--pid PID ...] [--no-items] [--no-yaml]
#
"""Recovers fish shell command history from fish process memory.

Two independent recovery techniques are used:

1. History-file records ("yaml"): fish's history file
   (~/.local/share/fish/fish_history) is a YAML-like text file::

       - cmd: sudo dnf install nmap
         when: 1762956131
         added_when: 1762956131      (fish 4.x only)
         paths:
           - /some/path

   fish mmaps this file while loading history and builds the same text in
   heap buffers when saving, so these records are carved out of the process's
   file-backed and anonymous memory.

2. In-memory history items ("item"): every command typed in the current
   session lives in a HistoryItem object until (and after) it is saved.
   Both fish 3.x (C++, std::wstring) and fish 4.x (Rust, Utf32String) keep the
   command text as UTF-32LE, referenced by a pointer that sits next to the
   string's length and next to one or two Unix timestamps (time_t / SystemTime).
   The plugin finds UTF-32 strings, finds pointers to them, and keeps only
   those whose pointer has a matching length and a plausible timestamp nearby.
   This recovers commands that were never written to disk (fish --private,
   deleted history file, session still open at acquisition time).
"""

import bisect
import datetime
import logging
import re
import struct
from array import array
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Tuple

vollog = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Volatility-independent carving logic (unit-testable on raw bytes)
# ---------------------------------------------------------------------------

# Timestamps outside this window are treated as noise (2000-01-01 .. 2100-01-01).
MIN_TIMESTAMP = 946684800
MAX_TIMESTAMP = 4102444800

# Largest command length accepted for an in-memory item, in characters.
MAX_COMMAND_CHARS = 65536

# A history-file record. The `cmd` line, then the `when` line; `added_when` and
# `paths` are optional. Commands are single lines (fish escapes \n and \\).
_YAML_RECORD = re.compile(
    rb"- cmd: ([^\n\x00]*)\n"
    rb"  when: ([0-9]{1,12})\n"
    rb"(?:  added_when: ([0-9]{1,12})\n)?"
    rb"(?:  paths:\n((?:    - [^\n\x00]*\n)*))?"
)

# One UTF-32LE code point that can appear in a command: tab, newline, printable
# ASCII, Latin-1 printable, rest of the BMP (minus surrogates are not checked
# for speed) and the supplementary planes (fish 4 also maps undecodable bytes
# into a private-use area, which falls in these ranges).
_U32_CHAR = (
    rb"(?:[\x09\x0a\x20-\x7e]\x00\x00\x00"
    rb"|[\xa0-\xff]\x00\x00\x00"
    rb"|[\x00-\xff][\x01-\xff]\x00\x00"
    rb"|[\x00-\xff][\x00-\xff][\x01-\x10]\x00)"
)
# Runs of at least 2 code points that start with a printable ASCII character.
# The ASCII-first rule matters: regex matching is not 4-byte aligned, and the
# permissive BMP alternatives would otherwise match one byte early (e.g.
# "\x00s\x00\x00" = U+7300) and swallow the real, aligned string.
_U32_RUN = re.compile(rb"[\x20-\x7e]\x00\x00\x00" + _U32_CHAR + rb"+")


class Region(NamedTuple):
    """A contiguous piece of process memory."""

    start: int
    data: bytes
    name: str


class Record(NamedTuple):
    """One recovered history entry."""

    address: int
    command: str
    timestamp: Optional[int]
    technique: str  # "yaml" or "item"
    region: str
    paths: Tuple[str, ...] = ()


def unescape_fish_yaml(raw: bytes) -> str:
    """Reverses fish's history escaping: '\\\\' -> '\\' and '\\n' -> newline."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if c == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt == 0x5C:
                out.append(0x5C)
                i += 2
                continue
            if nxt == 0x6E:  # 'n'
                out.append(0x0A)
                i += 2
                continue
        out.append(c)
        i += 1
    return out.decode("utf-8", errors="replace")


def carve_yaml_records(region: Region) -> Iterator[Record]:
    """Yields history-file records found in a region of memory."""
    for m in _YAML_RECORD.finditer(region.data):
        when = int(m.group(2))
        added = int(m.group(3)) if m.group(3) else None
        ts = when if MIN_TIMESTAMP <= when < MAX_TIMESTAMP else added
        if ts is not None and not (MIN_TIMESTAMP <= ts < MAX_TIMESTAMP):
            ts = None
        command = unescape_fish_yaml(m.group(1))
        if not command.strip():
            continue
        paths: Tuple[str, ...] = ()
        if m.group(4):
            paths = tuple(
                unescape_fish_yaml(line[6:])
                for line in m.group(4).split(b"\n")
                if line.startswith(b"    - ")
            )
        yield Record(region.start + m.start(), command, ts, "yaml", region.name, paths)


def _decode_utf32(data: bytes) -> Optional[str]:
    try:
        text = data.decode("utf-32-le")
    except (UnicodeDecodeError, ValueError):
        return None
    return text


def _plausible_command(text: str) -> bool:
    """Rejects strings that are unlikely to be something a person typed."""
    if not text or not text.strip():
        return False
    printable_ascii = sum(1 for ch in text if " " <= ch <= "~" or ch in "\t\n")
    return printable_ascii * 2 >= len(text)


def find_utf32_strings(regions: List[Region]) -> Dict[int, Tuple[int, int]]:
    """Finds UTF-32LE strings. Returns {virtual address: (region index, run length in chars)}."""
    starts: Dict[int, Tuple[int, int]] = {}
    for idx, region in enumerate(regions):
        data = region.data
        pos = 0
        search = _U32_RUN.search
        while True:
            m = search(data, pos)
            if m is None:
                break
            off = m.start()
            if off % 4:
                # UTF-32 buffers are 4-byte aligned; a misaligned match may be
                # covering an aligned string, so look again one byte later.
                pos = off + 1
                continue
            starts[region.start + off] = (idx, (m.end() - off) // 4)
            pos = m.end()
    return starts


def _ts(v: int) -> bool:
    return MIN_TIMESTAMP <= v < MAX_TIMESTAMP


def _timespec(words: array, j: int) -> Optional[int]:
    """Seconds of a Rust SystemTime {tv_sec: i64, tv_nsec: u32 + 4 pad bytes} at qword j."""
    if 0 <= j and j + 1 < len(words):
        secs = words[j]
        if _ts(secs) and (words[j + 1] & 0xFFFFFFFF) < 1_000_000_000:
            return secs
    return None


def _empty_or_valid_vec(begin: int, end: int, cap: int) -> bool:
    """libstdc++ std::vector {begin, end, end_of_storage}."""
    if begin == end == cap == 0:
        return True
    return 0x1000 <= begin <= end <= cap and not (begin | end | cap) & 7


def match_fish3_item(words: array, i: int) -> Optional[Tuple[int, int]]:
    """fish 3.x (C++) history_item_t, pointer at qword i.

    Observed layout (fish 3.7, libstdc++, x86-64), in qwords:
      +0 contents._M_p   +1 length   +2..+3 capacity / short-string buffer
      +4 creation_timestamp (time_t)  +5..+7 required_paths (std::vector)
      +8 identifier       +9 persist mode
    Returns (length, timestamp) or None.
    """
    if i + 8 >= len(words):
        return None
    length = words[i + 1]
    ts = words[i + 4]
    if not (1 <= length <= MAX_COMMAND_CHARS) or not _ts(ts):
        return None
    if not _empty_or_valid_vec(words[i + 5], words[i + 6], words[i + 7]):
        return None
    if i + 8 < len(words) and not (1 <= words[i + 8] < 1 << 32):
        return None  # history_identifier_t: a per-session counter starting at 1
    return length, ts


# The fish 4.9 layout observed on x86-64: timestamps at +5, required_paths at +2.
FISH4_KNOWN_SIGNATURE = (5, 2)
# Items needed before any other (unverified) layout is trusted.
MIN_ITEMS_FOR_UNKNOWN_LAYOUT = 3


def _rust_vec(cap: int, ptr: int, length: int) -> bool:
    """A Rust Vec {cap, ptr, len}; an empty Vec<T> has a dangling, aligned ptr (e.g. 8)."""
    if ptr == 0 or ptr & 7 or length > cap or cap > 1 << 20:
        return False
    return cap == 0 or ptr >= 0x1000


def match_fish4_item(words: array, i: int) -> List[Tuple[int, int, Tuple[int, int]]]:
    """fish 4.x (Rust) HistoryItem candidates, pointer at qword i.

    Observed layout (fish 4.9, x86-64), in qwords:
      -1 contents.cap  +0 contents.ptr  +1 contents.len
      +2..+4 required_paths (Vec {cap, ptr, len})
      +5..+6 last_added (SystemTime)  +7..+8 first_added (SystemTime)
    rustc may reorder struct fields between compiler versions, so the pair of
    adjacent SystemTime values is searched for within 8 qwords, and the
    required_paths Vec may sit right after `contents` or on either side of the
    timestamps. Items are stored back to back, so a neighbouring item's
    timestamps also fall in that window: every candidate is returned as
    (length, newest timestamp, signature), and the caller keeps the signature
    (timestamp offset, Vec offset) that most items in the process agree on.
    """
    found: List[Tuple[int, int, Tuple[int, int]]] = []
    if i < 1 or i + 1 >= len(words):
        return found
    length = words[i + 1]
    cap = words[i - 1]
    if not (1 <= length <= MAX_COMMAND_CHARS) or not (length <= cap <= 2 * length + 16):
        return found
    n = len(words)

    def vec_at(k: int) -> bool:
        return 0 <= k and k + 2 < n and _rust_vec(words[k], words[k + 1], words[k + 2])

    for j in range(max(0, i - 8), min(n - 3, i + 8)):
        a = _timespec(words, j)
        if a is None:
            continue
        b = _timespec(words, j + 2)
        if b is None:
            continue
        for k in (i + 2, j + 4, j - 3):
            if vec_at(k):
                found.append((length, max(a, b), (j - i, k - i)))
                break
    return found


def carve_history_items(regions: List[Region]) -> Iterator[Record]:
    """Finds in-memory HistoryItem objects (fish 3.x and 4.x).

    Every 8-byte-aligned qword that points at the start of a UTF-32 string is
    checked against the known HistoryItem layouts of fish 3.x and 4.x. Copies of
    the same command held by other structures (line editor, autosuggestion,
    pager, autoload cache) do not match and are ignored.

    A fish binary is either the C++ (3.x) or the Rust (4.x) build and all of its
    HistoryItems share one layout, so the layout supported by the most items in
    the process is chosen, and only matches of that layout are reported.
    """
    strings = find_utf32_strings(regions)
    region_starts = [r.start for r in regions]

    def region_for(addr: int) -> Optional[Tuple[Region, int]]:
        k = bisect.bisect_right(region_starts, addr) - 1
        if k >= 0:
            r = regions[k]
            if addr < r.start + len(r.data):
                return r, addr - r.start
        return None

    def read_text(addr: int, length: int, run: Optional[int]) -> Optional[Tuple[str, str]]:
        if run is not None and length > run:
            return None
        loc = region_for(addr)
        if loc is None:
            return None
        src_region, off = loc
        raw = src_region.data[off : off + length * 4]
        if len(raw) != length * 4:
            return None
        text = _decode_utf32(raw)
        if text is None or not _plausible_command(text):
            return None
        return text, src_region.name

    # candidates[layout] -> {(string address, text): (timestamp, region name)}
    candidates: Dict[object, Dict[Tuple[int, str], Tuple[int, str]]] = {}

    def add(layout, addr, text, ts, name):
        bucket = candidates.setdefault(layout, {})
        key = (addr, text)
        if key not in bucket or ts > bucket[key][0]:
            bucket[key] = (ts, name)

    for region in regions:
        usable = len(region.data) - (len(region.data) % 8)
        if usable <= 0:
            continue
        words = array("Q")
        if words.itemsize == 8:
            words.frombytes(region.data[:usable])
        else:  # pragma: no cover - platforms where C long long is not 64-bit
            words = array("Q", struct.unpack(f"<{usable // 8}Q", region.data[:usable]))

        for i, value in enumerate(words):
            if value < 0x1000 or value & 3:
                continue
            target = strings.get(value)
            sso = value == region.start + i * 8 + 16  # std::wstring local buffer
            if target is None and not sso:
                continue
            run = target[1] if target is not None else None

            hit3 = match_fish3_item(words, i)
            if hit3 is not None and (not sso or hit3[0] <= 3):
                got = read_text(value, hit3[0], run)
                if got:
                    add("fish3", value, got[0], hit3[1], got[1])
            if sso:
                continue
            for length, ts, sig in match_fish4_item(words, i):
                got = read_text(value, length, run)
                if got:
                    add(sig, value, got[0], ts, got[1])

    # Unfamiliar layouts (e.g. a fish 4 build from a different rustc) must be
    # confirmed by several items; isolated coincidences in freed memory are not.
    candidates = {
        k: v for k, v in candidates.items()
        if k in ("fish3", FISH4_KNOWN_SIGNATURE) or len(v) >= MIN_ITEMS_FOR_UNKNOWN_LAYOUT
    }
    if not candidates:
        return

    def rank(item):
        layout, bucket = item
        return (len(bucket), layout == "fish3", layout == FISH4_KNOWN_SIGNATURE)

    best_layout, best = max(candidates.items(), key=rank)
    vollog.debug(
        f"HistoryItem layout {best_layout}: {len(best)} items; others: "
        + ", ".join(f"{k}={len(v)}" for k, v in candidates.items() if k != best_layout)
    )
    for (addr, text), (ts, name) in best.items():
        yield Record(addr, text, ts, "item", name)


def merge_records(records: Iterable[Record], tolerance: int = 2) -> List[dict]:
    """Deduplicates records of the same command, merging their sources.

    Records of one command whose timestamps are within `tolerance` seconds are
    the same history entry (the copy in memory and the copy in the file can be a
    second apart). A record without a timestamp joins any entry of its command.
    """
    by_command: Dict[str, List[dict]] = {}
    untimed: List[Record] = []
    for rec in records:
        if rec.timestamp is None:
            untimed.append(rec)
            continue
        entries = by_command.setdefault(rec.command, [])
        entry = next((e for e in entries if abs(e["timestamp"] - rec.timestamp) <= tolerance), None)
        if entry is None:
            entry = {
                "command": rec.command,
                "timestamp": rec.timestamp,
                "address": rec.address,
                "techniques": set(),
                "regions": set(),
                "paths": set(),
            }
            entries.append(entry)
        else:
            entry["timestamp"] = max(entry["timestamp"], rec.timestamp)
        entry["techniques"].add(rec.technique)
        entry["regions"].add(rec.region)
        entry["paths"].update(rec.paths)

    for rec in untimed:
        entries = by_command.setdefault(rec.command, [])
        if not entries:
            entries.append(
                {"command": rec.command, "timestamp": None, "address": rec.address,
                 "techniques": set(), "regions": set(), "paths": set()}
            )
        entries[0]["techniques"].add(rec.technique)
        entries[0]["regions"].add(rec.region)
        entries[0]["paths"].update(rec.paths)

    merged = [e for entries in by_command.values() for e in entries]
    return sorted(
        merged,
        key=lambda e: (e["timestamp"] is None, e["timestamp"] or 0, e["address"]),
    )


def is_history_file(name: str) -> bool:
    return "fish_history" in (name or "")


# ---------------------------------------------------------------------------
# Volatility 3 plugin
# ---------------------------------------------------------------------------

try:
    from volatility3.framework import exceptions, interfaces, renderers
    from volatility3.framework.configuration import requirements
    from volatility3.framework.interfaces import plugins
    from volatility3.framework.objects import utility
    from volatility3.framework.renderers import conversion, format_hints
    from volatility3.plugins import timeliner
    from volatility3.plugins.linux import pslist

    _HAVE_VOLATILITY = True
except ImportError:  # allows the carving logic above to be imported standalone
    _HAVE_VOLATILITY = False


if _HAVE_VOLATILITY:

    class Fish(plugins.PluginInterface, timeliner.TimeLinerInterface):
        """Recovers fish shell command history from memory."""

        _required_framework_version = (2, 0, 0)
        _version = (1, 0, 0)

        PROCESS_NAMES = ("fish",)

        @classmethod
        def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
            return [
                requirements.ModuleRequirement(
                    name="kernel",
                    description="Linux kernel",
                    architectures=["Intel32", "Intel64"],
                ),
                requirements.VersionRequirement(
                    name="pslist", component=pslist.PsList, version=(4, 0, 0)
                ),
                requirements.VersionRequirement(
                    name="timeliner",
                    component=timeliner.TimeLinerInterface,
                    version=(1, 0, 0),
                ),
                requirements.ListRequirement(
                    name="pid",
                    element_type=int,
                    description="Process IDs to include (all other processes are excluded)",
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="no-yaml",
                    description="Skip carving history-file (YAML) records",
                    default=False,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="no-items",
                    description="Skip recovering in-memory history items (UTF-32 strings)",
                    default=False,
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="max-region-mb",
                    description="Skip memory regions larger than this many MiB (default 256)",
                    default=256,
                    optional=True,
                ),
            ]

        # -- memory collection --------------------------------------------

        def _collect_regions(self, task, proc_layer) -> Tuple[List[Region], List[Region]]:
            """Returns (anonymous/heap regions, fish_history file mappings)."""
            max_size = int(self.config.get("max-region-mb", 256)) * 1024 * 1024
            anon: List[Region] = []
            files: List[Region] = []
            for vma in task.mm.get_vma_iter():
                try:
                    start = int(vma.vm_start)
                    end = int(vma.vm_end)
                    flags = vma.get_protection()  # e.g. "rw-p" / "r-x-"
                    name = vma.get_name(self.context, task) or "?"
                    file_backed = vma.vm_file != 0
                except exceptions.InvalidAddressException:
                    continue
                size = end - start
                if size <= 0 or not flags.startswith("r"):
                    continue
                if size > max_size:
                    vollog.info(f"PID {task.pid}: skipping {size:#x}-byte region {name} at {start:#x}")
                    continue
                if file_backed and not is_history_file(name):
                    continue  # binaries, libraries, locale files, ...
                if "x" in flags:
                    continue
                if name == "[stack]":
                    continue
                try:
                    data = proc_layer.read(start, size, pad=True)
                except exceptions.InvalidAddressException:
                    continue
                region = Region(start, data, name)
                (files if file_backed else anon).append(region)
            anon.sort(key=lambda r: r.start)
            return anon, files

        # -- output -------------------------------------------------------

        def _generator(self, tasks):
            do_yaml = not self.config.get("no-yaml", False)
            do_items = not self.config.get("no-items", False)

            for task in tasks:
                try:
                    task_name = utility.array_to_string(task.comm)
                except exceptions.InvalidAddressException:
                    continue
                if task_name not in self.PROCESS_NAMES or not task.mm:
                    continue

                proc_layer_name = task.add_process_layer()
                if not proc_layer_name:
                    continue
                proc_layer = self.context.layers[proc_layer_name]

                anon, files = self._collect_regions(task, proc_layer)
                records: List[Record] = []
                if do_yaml:
                    for region in files + anon:
                        records.extend(carve_yaml_records(region))
                if do_items:
                    records.extend(carve_history_items(anon))

                have_file_view = any(r.technique == "yaml" and is_history_file(r.region) for r in records)

                for entry in merge_records(records):
                    if any(is_history_file(r) for r in entry["regions"]):
                        on_disk = "yes"
                    elif have_file_view:
                        on_disk = "no"
                    else:
                        on_disk = "unknown"
                    ts = entry["timestamp"]
                    yield (
                        0,
                        (
                            int(task.pid),
                            task_name,
                            conversion.unixtime_to_datetime(ts) if ts is not None else renderers.NotAvailableValue(),
                            entry["command"],
                            ",".join(sorted(entry["techniques"])),
                            on_disk,
                            format_hints.Hex(entry["address"]),
                        ),
                    )

        def _tasks(self):
            filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
            return pslist.PsList.list_tasks(self.context, self.config["kernel"], filter_func=filter_func)

        def run(self):
            return renderers.TreeGrid(
                [
                    ("PID", int),
                    ("Process", str),
                    ("CommandTime", datetime.datetime),
                    ("Command", str),
                    ("Technique", str),
                    ("InHistoryFile", str),
                    ("Address", format_hints.Hex),
                ],
                self._generator(self._tasks()),
            )

        def generate_timeline(self):
            for _depth, row in self._generator(self._tasks()):
                if isinstance(row[2], datetime.datetime):
                    description = f'{row[0]} ({row[1]}): "{row[3]}"'
                    yield (description, timeliner.TimeLinerType.CREATED, row[2])
