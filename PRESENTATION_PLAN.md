# linux.fish — Presentation Plan

A slide-by-slide plan for presenting the `linux.fish` Volatility 3 plugin. Each
slide has a **title**, **on-slide content** (keep it short), a **diagram
suggestion**, and **speaker notes** (what to say). Mermaid sketches are
included where a diagram helps; redraw them in PowerPoint (SmartArt, shapes, or
paste a rendered Mermaid image).

Suggested length: 14 slides, about 15–20 minutes.

---

## Slide 1 — Title

**On slide**
- `linux.fish`: Recovering fish shell history from Linux memory
- A Volatility 3 plugin
- Team names, course, date

**Diagram suggestion:** Simple graphic: a RAM chip → magnifying glass → a
terminal window showing `> sudo dnf install nmap`.

**Speaker notes:** Introduce the problem in one sentence: when investigators
capture RAM from a Linux machine, they want to know what the user typed. For
the fish shell, there was no tool to do that. We built one.

---

## Slide 2 — The problem

**On slide**
- Shell history is key evidence: what did the attacker/user run?
- Volatility 3 has `linux.bash` for Bash, but **nothing for fish**
- fish is the default-friendly shell on many desktops and is shipped by Fedora
- Disk history can be deleted, disabled (`fish --private`), or never written

**Diagram suggestion:** Two-column comparison table:

| Shell | Volatility plugin |
| --- | --- |
| Bash | `linux.bash` ✅ |
| fish | ❌ → **`linux.fish`** ✅ |

**Speaker notes:** Emphasize why memory matters: a careful attacker deletes
`~/.local/share/fish/fish_history` or runs fish in private mode. The commands
still exist in the running process's RAM.

---

## Slide 3 — Background: memory forensics workflow

**On slide**
- Acquire RAM (LiME / AVML)
- Build a symbol table for the kernel (dwarf2json → ISF)
- Analyze with Volatility 3 plugins

**Diagram suggestion:** Left-to-right pipeline.

```mermaid
flowchart LR
    A[Live Linux host] -->|AVML / LiME| B[(Memory image)]
    K[Kernel debug symbols] -->|dwarf2json| S[(ISF symbol table)]
    B --> V[Volatility 3]
    S --> V
    V --> P[linux.fish]
    P --> R[Recovered command history]
```

**Speaker notes:** Volatility needs the kernel's symbols to understand process
lists and memory maps. Our plugin sits on top of that and only deals with the
fish process itself.

---

## Slide 4 — Background: how fish stores history

**On slide**
- On disk: `~/.local/share/fish/fish_history` (YAML-like text)
- In memory: one `HistoryItem` object per command
- Text stored as **UTF-32** (4 bytes per character)
- fish 3.x = C++ (`std::wstring`); fish 4.x = Rust (`Utf32String`)

**Diagram suggestion:** Show a history-file snippet next to a memory box:

```
- cmd: sudo dnf install nmap
  when: 1762956131
  added_when: 1762956131     # fish 4.x only
  paths:
    - /some/path
```

and a second box: `s\0\0\0u\0\0\0d\0\0\0o\0\0\0` labeled "UTF-32 in the heap".

**Speaker notes:** These two forms are the basis of our two recovery
techniques. The file form is easy to find but may be missing; the in-memory
form is harder to find but always there while the session is open.

---

## Slide 5 — Plugin overview (the big picture)

**On slide**
- Find fish processes
- Collect the right memory regions
- Two independent techniques: **YAML carving** + **HistoryItem carving**
- Merge, de-duplicate, sort by time

**Diagram suggestion:** The main architecture diagram — reuse a smaller copy
of it on later slides with the current step highlighted.

```mermaid
flowchart TD
    A[Memory image] --> B[1. Find fish processes<br/>linux.pslist, comm == fish]
    B --> C[2. Collect memory regions<br/>heap + anon rw + fish_history mapping]
    C --> D[3a. Technique 'yaml'<br/>carve history-file records]
    C --> E[3b. Technique 'item'<br/>carve in-memory HistoryItems]
    D --> F[4. Merge & de-duplicate<br/>same command within 2 s]
    E --> F
    F --> G[Output table / CSV / Timeliner]
```

**Speaker notes:** Walk through each box quickly; the next slides go into
each step.

---

## Slide 6 — Steps 1 & 2: finding processes and memory

**On slide**
- `linux.pslist` → keep tasks named `fish` (optionally `--pid`)
- Walk each process's memory map (VMAs)
- **Keep:** heap, anonymous read/write regions, mapped `fish_history`
- **Skip:** code, shared libraries, stack, regions > 256 MiB

**Diagram suggestion:** A vertical "process address space" bar with colored
segments: green = kept (heap, anon rw, fish_history mmap), gray = skipped
(`/usr/bin/fish` code, `libc.so`, `[stack]`).

**Speaker notes:** Filtering keeps the scan fast and reduces false positives.
Key point: fish memory-maps its history file, and that mapping **survives even
if the file is deleted** with `rm`, so we still recover it.

---

## Slide 7 — Technique 1: history-file ("yaml") carving

**On slide**
- Regex finds `- cmd: … / when: … / added_when: … / paths:` records
- Works on the mmapped file **and** heap copies (fish builds the text when saving)
- Undo fish's escaping: `\n` → newline, `\\` → `\`
- Timestamps sanity-checked (year 2000–2100)

**Diagram suggestion:** Raw memory bytes with a record highlighted → arrow →
a parsed row `{command, timestamp, paths}`.

**Speaker notes:** This is the simpler, high-confidence technique. Its
weakness: commands that never got written to the file (private mode, current
unsaved session) are not here.

---

## Slide 8 — Technique 2: in-memory HistoryItem carving

**On slide**
1. Find UTF-32 strings (4-byte aligned, start with printable ASCII)
2. Find 8-byte pointers to the start of those strings
3. Keep a pointer **only if** the memory around it looks like a `HistoryItem`
4. Read the length and timestamp from the structure

**Diagram suggestion:** Pointer diagram:

```mermaid
flowchart LR
    subgraph HistoryItem [HistoryItem struct in heap]
      P[ptr] --- L[length] --- X[...] --- T[timestamp]
    end
    P -->|points to| S["UTF-32 text: 'g','i','t',' ','p','u','s','h'"]
```

**Speaker notes:** Many copies of a command float around in memory (line
editor, autosuggestions, pager). Only the copy owned by a real `HistoryItem`
has the right neighbors: a matching length and a plausible timestamp. That is
what gives us zero false positives.

---

## Slide 9 — Structure layouts: fish 3 vs fish 4

**On slide**

| fish | Layout around the pointer (8-byte slots) |
| --- | --- |
| 3.x (C++) | `+1` length, `+4` timestamp, `+5..+7` paths vector, `+8` item id |
| 4.x (Rust) | `-1` capacity, `+1` length, `+2..+4` paths Vec, `+5..+8` two `SystemTime`s |

**Diagram suggestion:** Two side-by-side rows of boxes (one box per 8-byte
slot), labeled with offsets −1 … +8. Color-code: pointer (blue), length
(green), timestamps (orange), paths vector (purple).

**Speaker notes:** fish 4 was rewritten in Rust, and Rust is allowed to
reorder struct fields between compiler versions. We can't hard-code one layout
for fish 4.

---

## Slide 10 — Handling unknown layouts: voting

**On slide**
- For fish 4, try nearby offsets for the timestamps and paths vector
- Each candidate layout gets "votes" from matching items
- Pick the layout **most items agree on**
- Unfamiliar layouts need **≥ 3 items** to be trusted
- Prevents a neighbor's timestamp being assigned to the wrong command

**Diagram suggestion:** Bar chart: candidate layouts on the x-axis
(e.g. `(5,2)`, `(3,2)`, `(-4,5)`), vote counts on the y-axis; the winning bar
highlighted.

**Speaker notes:** Since every HistoryItem in one fish binary has the same
layout, a majority vote is a robust way to auto-detect it. Random coincidences
in freed memory don't form a consistent majority.

---

## Slide 11 — Step 4: merging and output

**On slide**
- Same command within 2 seconds → one entry, sources combined
- Output columns: PID, Process, CommandTime, Command, Technique, InHistoryFile, Address
- `InHistoryFile = no` + `Technique = item` → **existed only in memory**
- Integrates with `timeliner.Timeliner`; CSV export with `-r csv`

**Diagram suggestion:** Screenshot of real `vol -f image linux.fish` output
(take one from a test run), with the "memory-only" rows highlighted.

**Speaker notes:** The InHistoryFile column is the forensic payoff: it tells
the investigator which commands someone may have tried to hide.

```
vol -f fedora.lime linux.fish
vol -f fedora.lime linux.fish --pid 2314
vol -f fedora.lime -r csv linux.fish > fish_history.csv
```

---

## Slide 12 — Testing approach

**On slide**
- Sandboxed: temporary HOME, every external command is a no-op stub
- `test_carving.py`: 10 unit tests on synthetic memory
- `live_fish_test.py`: types 10 known commands in real fish, reads live memory
- `volatility_glue_test.py`: runs the real plugin class + renderer
- `layout_probe.py`: dumps memory around each HistoryItem to verify layouts

**Diagram suggestion:** Testing pyramid — unit tests (base) → live process
tests (middle) → Volatility integration (top) → full memory image (dashed,
"next step").

**Speaker notes:** The live test is the most convincing: known input, real
fish binary, measured recall and timestamp accuracy.

---

## Slide 13 — Results

**On slide**

| Scenario | fish 3.7 | fish 4.9 |
| --- | --- | --- |
| Normal (saved + live session) | 10/10 | 10/10 |
| `fish --private` | 5/5 | 5/5 |
| `fish_history` deleted | 10/10 | 10/10 |
| `history clear-session` | 1/10 | 0/10 |

- **0 false positives**, all timestamps within 1 second

**Diagram suggestion:** Grouped bar chart (recall % per scenario, one bar per
fish version). Call out the "deleted" and "private" bars — the cases where
disk forensics would fail.

**Speaker notes:** Be upfront about clear-session: it frees the items, so
there's nothing left to find. This is an honest limitation, not a bug.

---

## Slide 14 — Limitations & next steps

**On slide**
- Only processes running at capture time
- `history clear` frees items; swapped-out pages aren't in the image
- x86-64 only; fish 4 layout confirmed on one Rust build
- **Next:** test on a full Fedora memory image (AVML capture + dwarf2json ISF)
- Future: more fish builds, other architectures

**Diagram suggestion:** Two-column slide: "Limitations" (left, gray) vs.
"Next steps" (right, accent color), or a short roadmap timeline:
`Prototype ✅ → Live tests ✅ → Full Fedora image ⏳ → Broader builds`.

**Speaker notes:** The tools for the next step (AVML for acquisition,
dwarf2json for the symbol table) are already in the project directory.

---

## Slide 15 — Questions / Demo (optional)

**On slide**
- Live demo or recorded terminal capture
- Questions?

**Demo script suggestion**
1. Open fish, type a few commands, run `rm ~/.local/share/fish/fish_history`
2. Capture memory (or run `live_fish_test.py --delete-history`)
3. Run the plugin and show the commands recovered, with `InHistoryFile` flags

---

## Diagram checklist

| # | Diagram | Slide | Type |
| --- | --- | --- | --- |
| 1 | Memory forensics pipeline | 3 | Flowchart |
| 2 | History file vs. UTF-32 heap text | 4 | Side-by-side boxes |
| 3 | Plugin architecture (reuse with highlights) | 5–11 | Flowchart |
| 4 | Process address space, kept vs. skipped | 6 | Stacked bar |
| 5 | Record carving: bytes → parsed row | 7 | Annotated graphic |
| 6 | Pointer → UTF-32 string | 8 | Pointer diagram |
| 7 | fish 3 vs fish 4 struct layouts | 9 | Slot/box diagram |
| 8 | Layout voting | 10 | Bar chart |
| 9 | Real plugin output | 11 | Screenshot |
| 10 | Testing pyramid | 12 | Pyramid |
| 11 | Recall results | 13 | Grouped bar chart |
| 12 | Roadmap | 14 | Timeline |
