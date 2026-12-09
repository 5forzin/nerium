"""Sample Duck Detector's Dalvik heap regions while it scans and report LSPosed keyword hits.

Mirrors feature/lsposed/.../heap_probe.cpp of Duck 1173: the first six readable dalvik regions
of /proc/<pid>/maps, three 256 KiB windows each, lowercase keyword match. Needs a root adbd.
Usage: heapwatch.py <seconds>
"""
import re
import subprocess
import sys
import time

KEYWORDS = [b"lsposed", b"org.lsposed", b"de.robv.android.xposed", b"xposedbridge", b"handlehookedmethod",
            b"lsplant", b"libxposed", b"edxposed", b"lspatch", b"lsposed-bridge", b"lsphooker_"]
WINDOW = 256 * 1024
PACKAGE = "com.eltavine.duckdetector"


def adb(*args):
    return subprocess.run(["adb", "-s", "emulator-5554", *args], capture_output=True).stdout


def pid():
    value = adb("shell", "pidof", PACKAGE).decode().strip()
    return value if value.isdigit() else None


def regions(target):
    found = []
    lines = adb("exec-out", "cat", f"/proc/{target}/maps").decode(errors="replace").splitlines()
    for line in lines:
        match = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)", line)
        if not match:
            continue
        start, end, perms, name = int(match.group(1), 16), int(match.group(2), 16), match.group(3), match.group(4).lower()
        if perms[0] == "r" and any(key in name for key in ("dalvik-main space", "dalvik-data space", "dalvik-large object space",
                                                            "dalvik-alloc space", "dalvik-zygote space")):
            found.append((start, end, match.group(4)))
            if len(found) == 6:
                break
    return found


def printable(data):
    return bytes(char if 32 <= char < 127 else 46 for char in data).decode("ascii")


def main():
    seconds = int(sys.argv[1])
    seen = set()
    layout = None
    passes = 0
    deadline = time.time() + seconds
    while time.time() < deadline:
        target = pid()
        if not target:
            time.sleep(0.5)
            continue
        found = regions(target)
        passes += 1
        current = [(hex(end - start), name) for start, end, name in found]
        if current != layout:
            layout = current
            print(f"[{time.strftime('%T')}] pid={target} pass={passes} candidates={current}", flush=True)
        for start, end, name in found:
            size = end - start
            offsets = sorted({0, size // 2 if size > WINDOW else 0, size - WINDOW if size > WINDOW else 0})
            for offset in offsets:
                if size <= offset:
                    continue
                length = min(WINDOW, size - offset)
                data = adb("exec-out", "dd", f"if=/proc/{target}/mem", "bs=4096", f"skip={(start + offset) // 4096}",
                           f"count={(length + 4095) // 4096}")[:length].lower()
                for keyword in KEYWORDS:
                    position = data.find(keyword)
                    while position != -1:
                        context = printable(data[max(0, position - 200):position + 600])
                        key = (name, offset, context[:120])
                        if key not in seen:
                            seen.add(key)
                            print(f"[{time.strftime('%T')}] HIT {keyword.decode()} in {name!r} size=0x{size:x} window=0x{offset:x} at=0x{start + offset + position:x}", flush=True)
                            print("     ", context, flush=True)
                        position = data.find(keyword, position + 1)
    print(f"[{time.strftime('%T')}] done: {passes} passes, {len(seen)} distinct hits", flush=True)


if __name__ == "__main__":
    main()
