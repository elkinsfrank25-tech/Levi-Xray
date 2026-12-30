#!/usr/bin/env python3
"""Local signature check for Levi-Xray. No game files are uploaded or modified."""
import hashlib
import sys
import zipfile
from pathlib import Path

# BedrockTools reference patterns. A match is only a lead, NOT proof that an
# offset is safe/compatible with the installed Minecraft build.
PATTERNS = {
    "RenderChunkCoordinatorSetAllDirty": "? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 48 D0 3B D5 F4 03 02 2A F3 03 00 AA ? ? ? F9",
    "BlockTessellatorTessellateBlockInWorld": "? ? ? D5 F9 03 05 AA F4 03 04 AA 68 16 40 F9 FB 03 03 AA F5 03 00 AA F6 03 02 2A F7 03 01 2A",
    "RenderChunkBuilderBuild": "? ? ? D1 48 D0 3B D5 F3 03 05 AA FA 03 04 2A E8 23 00 F9 F6 03 03 2A FC 03 00 AA 08 15 40 F9",
    "BlockGraphicsForBlock": "? ? ? D6 E0 03 13 AA ? ? ? ? ? ? ? 36 E0 03 13 AA ? ? ? ? ? ? ? ? 09 ? ? F9",
    "RenderChunkGeometryBuild": "? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 FD 03 00 91 F5 03 05 AA F6 03 04 2A F7 03 03 2A F4 03 01 AA F3 03 00 AA ? ? ? ? ? ? ? F9 E0 03 14 AA E1 03 13 AA E2 03 1F 2A",
}

def read_binary(path):
    p = Path(path)
    if p.suffix.lower() == ".apk":
        with zipfile.ZipFile(p) as z:
            candidates = [n for n in z.namelist()
                          if n.endswith("/lib/arm64-v8a/libminecraftpe.so")
                          or n == "lib/arm64-v8a/libminecraftpe.so"]
            if not candidates:
                raise RuntimeError("No ARM64 libminecraftpe.so found inside this APK. Try the arm64 split APK.")
            name = candidates[0]
            data = z.read(name)
            return data, f"{p.name}!/{name}"
    return p.read_bytes(), str(p)

def find_all(data, pattern):
    tokens = pattern.split()
    values = [None if t == "?" else int(t, 16) for t in tokens]
    # Search using the longest fixed-byte run first; this is much faster
    # than checking every possible byte offset in a large game library.
    runs = []
    i = 0
    while i < len(values):
        if values[i] is None:
            i += 1
            continue
        j = i
        while j < len(values) and values[j] is not None:
            j += 1
        runs.append((j - i, i, bytes(values[i:j])))
        i = j
    if not runs:
        return []
    _, anchor_offset, anchor = max(runs)
    hits = []
    pos = 0
    width = len(values)
    while len(hits) < 20:
        found = data.find(anchor, pos)
        if found < 0:
            break
        start = found - anchor_offset
        pos = found + 1
        if start < 0 or start + width > len(data):
            continue
        if all(v is None or data[start+k] == v for k, v in enumerate(values)):
            hits.append(start)
    return hits

def main():
    if len(sys.argv) != 2:
        print("Usage: python scan_minecraft.py /path/to/base.apk")
        print("   or: python scan_minecraft.py /path/to/libminecraftpe.so")
        return 2
    try:
        data, source = read_binary(sys.argv[1])
    except Exception as e:
        print("ERROR:", e)
        return 1
    print("SOURCE:", source)
    print("SIZE:", len(data))
    print("SHA256:", hashlib.sha256(data).hexdigest())
    print("ARCH: ARM64 pattern scan")
    print()
    for name, pattern in PATTERNS.items():
        hits = find_all(data, pattern)
        print(f"{name}: " + (", ".join(f"0x{x:X}" for x in hits) if hits else "NO MATCH"))
    print()
    print("Send only this text report. Do NOT upload or share the APK/library.")
    print("A match still needs validation against the exact game build before any hook is used.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
