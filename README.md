# linux.fish: a Volatility 3 plugin for fish shell history

`linux.fish` recovers the command history of the fish shell from a Linux memory
image. It works on fish 3.x (C++) and fish 4.x (Rust, the version Fedora ships).
Volatility 3 already has `linux.bash` for Bash; this is the fish equivalent.

## Install

Copy `fish.py` into Volatility's Linux plugins:

```
cp fish.py ~/volatility3/volatility3/framework/plugins/linux/fish.py
```

Or keep it outside Volatility with `-p`, in a folder named `linux`:

```
mkdir -p ~/vol-plugins/linux && cp fish.py ~/vol-plugins/linux/
vol -p ~/vol-plugins linux.fish -h
```

Tested with Volatility 3 2.28.2 on Python 3.13.

## Usage

```
vol -f fedora.lime linux.fish
vol -f fedora.lime linux.fish --pid 2314
vol -f fedora.lime -r csv linux.fish > fish_history.csv
vol -f fedora.lime timeliner.Timeliner     # fish commands appear in the timeline
```

| Option | Meaning |
| --- | --- |
| `--pid PID ...` | Only these processes |
| `--no-yaml` | Skip history-file records |
| `--no-items` | Skip in-memory history items |
| `--max-region-mb N` | Skip memory regions larger than N MiB (default 256) |

### Output

| Column | Meaning |
| --- | --- |
| PID, Process | The fish process |
| CommandTime | When the command was last run (UTC), the value fish writes as `when:` |
| Command | The command line, newlines and backslashes restored |
| Technique | `yaml` (history-file text), `item` (in-memory history object), or both |
| InHistoryFile | `yes` if found in the mapped `fish_history`; `no` if the file view exists but lacks it; `unknown` if fish had no file mapped |
| Address | Virtual address in the process where the command was found |

A command with Technique `item` and InHistoryFile `no` existed only in memory.

## How it works

1. **Find fish processes** with `linux.pslist` (`comm == "fish"`).
2. **Collect memory**: the heap and other anonymous read/write regions, plus any
   file-backed mapping of `fish_history`. Code, libraries and the stack are skipped.
3. **History-file records.** fish's history file is YAML-like:

   ```
   - cmd: sudo dnf install nmap
     when: 1762956131
     added_when: 1762956131     # fish 4.x only
     paths:
       - /some/path
   ```

   fish mmaps this file while running and builds the same text in the heap when
   saving. The plugin carves these records and undoes fish's escaping (`\n`, `\\`).
   The mapping survives `rm fish_history`, so a deleted file is still recovered.
4. **In-memory history items.** Every command typed in the session is a
   `HistoryItem` whose text is UTF-32 (fish 3: `std::wstring`; fish 4: `Utf32String`).
   The plugin finds UTF-32 strings, then pointers to them, and keeps a pointer only
   if the memory around it matches a HistoryItem layout:

   | fish | Layout around the pointer (8-byte slots) |
   | --- | --- |
   | 3.x (C++) | `+1` length, `+4` timestamp, `+5..+7` paths vector, `+8` item id |
   | 4.x (Rust) | `-1` capacity, `+1` length, `+2..+4` paths Vec, `+5..+8` two `SystemTime`s |

   Rust may reorder struct fields between compiler versions, so for fish 4 the
   plugin tries nearby offsets and keeps the layout most items agree on. This also
   prevents a neighbouring item's timestamp being assigned to the wrong command.
   An unfamiliar layout must be confirmed by at least 3 items.
5. **Merge** duplicates (same command within 2 seconds) and sort by time.

## Testing

All tests are in `tests/`. They run real fish shells inside a sandbox (temporary
HOME; every external command the tests type is a no-op stub), so they are safe
to run on your own machine.

| Test | What it checks |
| --- | --- |
| `test_carving.py` | 10 unit tests on synthetic memory: YAML parsing, both layouts, short strings, reordered layouts, false-positive rejection, merging |
| `live_fish_test.py <fish>` | Types 10 known commands across two sessions, reads the live process memory, and reports recall, false positives and timestamp accuracy |
| `volatility_glue_test.py <fish>` | Runs the real plugin class and Volatility's renderer against a live fish (kernel objects stubbed) |
| `layout_probe.py <fish>` | Prints the memory around each HistoryItem; use it to confirm the layout on your Fedora fish build |

```
python3 tests/test_carving.py
python3 tests/live_fish_test.py /usr/bin/fish [--private | --delete-history | --clear-session]
```

Results from development (fish 3.7.0 from Ubuntu, fish 4.9.3 built from source):

| Scenario | fish 3.7 | fish 4.9 |
| --- | --- | --- |
| Normal (previous session saved + live session) | 10/10 | 10/10 |
| `fish --private` live session | 5/5 | 5/5 |
| `fish_history` deleted during the session | 10/10 | 10/10 |
| `history clear-session` run before capture | 1/10 | 0/10 |

There were no false positives and no wrong timestamps (each checked to within 1 s of
when the command was typed) in any scenario.

## Limitations

- Only processes running at acquisition time are examined. History of closed
  sessions is only on disk (or in the page cache; see `linux.pagecache.Files`).
- `history clear-session` / `history clear` free the items; only the
  history-file text, if any, remains.
- Pages swapped out are not in the RAM image.
- x86-64 only. The fish 4 layout was confirmed on one Rust build: run
  `layout_probe.py` against Fedora's `/usr/bin/fish` to verify.
- Not yet tested on a full Fedora memory image (LiME/AVML + ISF): that is the
  next step of the project.
