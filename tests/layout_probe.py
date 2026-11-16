"""Prints the qwords around every pointer to a known command's UTF-32 text.

Used to learn the in-memory HistoryItem layout of a given fish build.
Run it against the fish on your Fedora machine to confirm the plugin's layout
assumptions hold for that build: the probe types three harmless commands in a
sandboxed fish and prints, for every pointer to each command's text, the qwords
around it with the pointer, length and timestamps tagged.
Usage: python3 layout_probe.py /usr/bin/fish
"""
import os
import shutil
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import live_fish_test as t  # noqa: E402

fish = sys.argv[1]
cmds = ["echo layout-probe-one", "uname -a", "sudo dnf install -y nmap"]
home, env = t.sandbox()
pid, fd = t.spawn_fish(fish, [fish, "-i"], env)
for c in cmds:
    os.write(fd, c.encode() + b"\r")
    t.drain(fd, 0.6)
now = int(time.time())
print(f"{fish}: now={now} ({now:#x})")
anon, _ = t.read_regions(pid)
for c in cmds:
    needle = c.encode("utf-32-le")
    for r in anon:
        i = r.data.find(needle)
        while i != -1:
            tgt = r.start + i
            for r2 in anon:
                p = struct.pack("<Q", tgt)
                j = r2.data.find(p)
                while j != -1:
                    if j % 8 == 0 and j >= 64:
                        q = struct.unpack_from("<17Q", r2.data, j - 64)
                        cells = []
                        for k, v in enumerate(q):
                            tag = ""
                            if abs(v - now) < 3600:
                                tag = "<TS>"
                            elif v == len(c):
                                tag = "<LEN>"
                            elif v == tgt:
                                tag = "<PTR>"
                            cells.append(f"[{k-8:+d}]{v:x}{tag}")
                        print(f"  {c!r} ptr@{r2.start+j:#x}: " + " ".join(cells))
                    j = r2.data.find(p, j + 1)
            i = r.data.find(needle, i + 1)
os.kill(pid, 9)
os.waitpid(pid, 0)
shutil.rmtree(home, ignore_errors=True)
