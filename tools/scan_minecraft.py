#!/usr/bin/env python3
"""Local Levi-Xray signature and ELF mapper. Never uploads or modifies game files."""
import hashlib
import struct
import sys
import zipfile
from pathlib import Path

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
except ImportError:
    Cs = None

PATTERNS = {
    "RenderChunkCoordinatorSetAllDirty": "? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 48 D0 3B D5 F4 03 02 2A F3 03 00 AA ? ? ? F9",
    "BlockTessellatorTessellateBlockInWorld": "? ? ? D5 F9 03 05 AA F4 03 04 AA 68 16 40 F9 FB 03 03 AA F5 03 00 AA F6 03 02 2A F7 03 01 2A",
    "RenderChunkBuilderBuild": "? ? ? D1 48 D0 3B D5 F3 03 05 AA FA 03 04 2A E8 23 00 F9 F6 03 03 2A FC 03 00 AA 08 15 40 F9",
    "BlockGraphicsForBlock": "? ? ? D6 E0 03 13 AA ? ? ? ? ? ? ? 36 E0 03 13 AA ? ? ? ? ? ? ? ? 09 ? ? F9",
    "RenderChunkGeometryBuild": "? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 FD 03 00 91 F5 03 05 AA F6 03 04 2A F7 03 03 2A F4 03 01 AA F3 03 00 AA ? ? ? ? ? ? ? F9 E0 03 14 AA E1 03 13 AA E2 03 1F 2A",
    "BlockTessellatorTessellateFaceDown": "? ? ? D1 ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 57 D0 3B D5 ? ? ? 91 F6 03 03 AA ? ? ? F9 F5 03 02 AA F4 03 00 AA F3 03 01 AA ? ? ? F8 ? ? ? 39 ? ? ? 39 1F 01 00 71 98 00 8A 9A ? ? ? 37 ? ? ? 39 ? ? ? 34 ? ? ? F9 ? ? ? B4 ? ? ? F9 ? ? ? 91 ? ? ? 91 ? ? ? ? ? ? ? ? ? ? ? F9 ? ? ? 91 ? ? ? ? ? ? ? F9 ? ? ? 3D ? ? ? F9 ? ? ? 52 ? ? ? 3D ? ? ? 39 E0 03 13 AA E1 03 1F 2A ? ? ? ? ? ? ? 2D ? ? ? BD ? ? ? BD",
    "BlockTessellatorTessellateFaceUp": "? ? ? D1 ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 57 D0 3B D5 ? ? ? 91 F6 03 03 AA ? ? ? F9 F5 03 02 AA F4 03 00 AA F3 03 01 AA ? ? ? F8 ? ? ? 39 ? ? ? 39 1F 01 00 71 98 00 8A 9A ? ? ? 37 ? ? ? 39 ? ? ? 34 ? ? ? F9 ? ? ? B4 ? ? ? F9 ? ? ? 91 ? ? ? 91 ? ? ? ? ? ? ? ? ? ? ? F9 ? ? ? 91 ? ? ? ? ? ? ? F9 ? ? ? 3D ? ? ? F9 ? ? ? 52 ? ? ? 3D ? ? ? 39 E0 03 13 AA ? ? ? 52 ? ? ? ? ? ? ? 2D ? ? ? BD ? ? ? BD",
    "BlockTessellatorTessellateFaceNorth": "? ? ? D1 ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 57 D0 3B D5 ? ? ? 91 F6 03 03 AA ? ? ? F9 F5 03 02 AA F4 03 00 AA F3 03 01 AA ? ? ? F8 ? ? ? 39 ? ? ? 39 1F 01 00 71 98 00 8A 9A ? ? ? 37 ? ? ? 39 ? ? ? 34 ? ? ? F9 ? ? ? B4 ? ? ? F9 ? ? ? 91 ? ? ? 91 ? ? ? ? ? ? ? ? ? ? ? F9 ? ? ? 91 ? ? ? ? ? ? ? F9 ? ? ? 3D ? ? ? F9 ? ? ? 52 ? ? ? 3D ? ? ? 39 E0 03 13 AA ? ? ? 52 ? ? ? ? ? ? ? 2D ? ? ? BD ? ? ? 2D ? ? ? BD ? ? ? BD 04 38 22 1E 61 38 21 1E ? ? ? BD A5 08 24 1E 04 08 24 1E C6 08 21 1E E7 08 21 1E ? ? ? BD 28 20 20 1E 4B 28 24 1E 49 28 25 1E 68 38 26 1E 6A 38 27 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? 39 ? ? ? 34 ? ? ? 91 E0 03 13 AA ? ? ? ? ? ? ? BD ? ? ? BD ? ? ? BD ? ? ? 52 ? ? ? BD 2B 40 20 1E ? ? ? 39 ? ? ? 39 ? ? ? 91 E1 03 16 AA ? ? ? 71 08 15 9F 1A 1F 01 00 71 6C 1D 29 1E 2B 1D 2B 1E ? ? ? ? ? ? ? 39 ? ? ? 37 ? ? ? 35 E0 03 15 AA ? ? ? ? ? ? ? 91 ? ? ? 52 ? ? ? ? ? ? ? 37 ? ? ? 91 ? ? ? 52 ? ? ? ? ? ? ? 36 ? ? ? 91 ? ? ? ?",
    "BlockTessellatorTessellateFaceSouth": "? ? ? D1 ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 57 D0 3B D5 ? ? ? 91 F6 03 03 AA ? ? ? F9 F5 03 02 AA F4 03 00 AA F3 03 01 AA ? ? ? F8 ? ? ? 39 ? ? ? 39 1F 01 00 71 98 00 8A 9A ? ? ? 37 ? ? ? 39 ? ? ? 34 ? ? ? F9 ? ? ? B4 ? ? ? F9 ? ? ? 91 ? ? ? 91 ? ? ? ? ? ? ? ? ? ? ? F9 ? ? ? 91 ? ? ? ? ? ? ? F9 ? ? ? 3D ? ? ? F9 ? ? ? 52 ? ? ? 3D ? ? ? 39 E0 03 13 AA ? ? ? 52 ? ? ? ? ? ? ? 2D ? ? ? BD ? ? ? 2D ? ? ? BD ? ? ? BD 04 38 22 1E 61 38 21 1E ? ? ? BD A5 08 24 1E 04 08 24 1E C6 08 21 1E E7 08 21 1E ? ? ? BD 28 20 20 1E 4A 28 24 1E 49 28 25 1E 68 38 26 1E 6F 38 27 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD",
    "BlockTessellatorTessellateFaceWest": "? ? ? D1 ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 57 D0 3B D5 ? ? ? 91 F6 03 03 AA ? ? ? F9 F5 03 02 AA F4 03 00 AA F3 03 01 AA ? ? ? F8 ? ? ? 39 ? ? ? 39 1F 01 00 71 98 00 8A 9A ? ? ? 37 ? ? ? 39 ? ? ? 34 ? ? ? F9 ? ? ? B4 ? ? ? F9 ? ? ? 91 ? ? ? 91 ? ? ? ? ? ? ? ? ? ? ? F9 ? ? ? 91 ? ? ? ? ? ? ? F9 ? ? ? 3D ? ? ? F9 ? ? ? 52 ? ? ? 3D ? ? ? 39 E0 03 13 AA ? ? ? 52 ? ? ? ? ? ? ? 2D ? ? ? BD ? ? ? 2D ? ? ? BD ? ? ? BD 04 38 22 1E 61 38 21 1E ? ? ? BD A5 08 24 1E 04 08 24 1E C6 08 21 1E E7 08 21 1E ? ? ? BD 28 20 20 1E 4B 28 24 1E 49 28 25 1E 68 38 26 1E 6A 38 27 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? 39 ? ? ? 34 ? ? ? 91 E0 03 13 AA ? ? ? ? ? ? ? BD ? ? ? BD ? ? ? BD ? ? ? 52 ? ? ? BD 2B 40 20 1E ? ? ? 39 ? ? ? 39 ? ? ? 91 E1 03 16 AA ? ? ? 71 08 15 9F 1A 1F 01 00 71 6D 1D 29 1E 2C 1D 2B 1E ? ? ? ? ? ? ? 39 ? ? ? 37 ? ? ? 35 E0 03 15 AA ? ? ? ? ? ? ? 91 ? ? ? 52 ? ? ? ? ? ? ? 37 ? ? ? 91 ? ? ? 52 ? ? ? ? ? ? ? 36 ? ? ? 91 ? ? ? ?",
    "BlockTessellatorTessellateFaceEast": "? ? ? D1 ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? 6D ? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 57 D0 3B D5 ? ? ? 91 F6 03 03 AA ? ? ? F9 F5 03 02 AA F4 03 00 AA F3 03 01 AA ? ? ? F8 ? ? ? 39 ? ? ? 39 1F 01 00 71 98 00 8A 9A ? ? ? 37 ? ? ? 39 ? ? ? 34 ? ? ? F9 ? ? ? B4 ? ? ? F9 ? ? ? 91 ? ? ? 91 ? ? ? ? ? ? ? ? ? ? ? F9 ? ? ? 91 ? ? ? ? ? ? ? F9 ? ? ? 3D ? ? ? F9 ? ? ? 52 ? ? ? 3D ? ? ? 39 E0 03 13 AA ? ? ? 52 ? ? ? ? ? ? ? 2D ? ? ? BD ? ? ? 2D ? ? ? BD ? ? ? BD 04 38 22 1E 61 38 21 1E ? ? ? BD A5 08 24 1E 04 08 24 1E C6 08 21 1E E7 08 21 1E ? ? ? BD 28 20 20 1E 4A 28 24 1E 48 28 25 1E 69 38 26 1E 6D 38 27 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD 48 20 20 1E ? ? ? 54 ? ? ? BD",
}

def read_binary(path):
    p = Path(path)
    if p.suffix.lower() == ".apk":
        with zipfile.ZipFile(p) as z:
            candidates = [n for n in z.namelist()
                          if n.endswith("/lib/arm64-v8a/libminecraftpe.so")
                          or n == "lib/arm64-v8a/libminecraftpe.so"]
            if not candidates:
                raise RuntimeError("No ARM64 libminecraftpe.so found inside this APK. Use the arm64 split APK.")
            name = candidates[0]
            return z.read(name), f"{p.name}!/{name}"
    return p.read_bytes(), str(p)

def find_all(data, pattern):
    values = [None if t == "?" else int(t, 16) for t in pattern.split()]
    runs, i = [], 0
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
    hits, pos, width = [], 0, len(values)
    while len(hits) < 20:
        found = data.find(anchor, pos)
        if found < 0:
            break
        start = found - anchor_offset
        pos = found + 1
        if start >= 0 and start + width <= len(data):
            if all(v is None or data[start+k] == v for k, v in enumerate(values)):
                hits.append(start)
    return hits

def parse_elf(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    if data[4] != 2 or data[5] != 1:
        return {"error": "Not a 64-bit little-endian ELF"}
    machine = struct.unpack_from("<H", data, 18)[0]
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize < 56 or phoff + phentsize * phnum > len(data):
        return {"error": "Invalid ELF program-header table"}
    loads, notes = [], []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", data, off)
        item = (p_offset, p_vaddr, p_filesz, p_memsz, p_flags)
        if p_type == 1:
            loads.append(item)
        elif p_type == 4:
            notes.append((p_offset, p_filesz))
    build_id = None
    for off, size in notes:
        end, cur = min(off + size, len(data)), off
        while cur + 12 <= end:
            namesz, descsz, ntype = struct.unpack_from("<III", data, cur)
            cur += 12
            name = data[cur:cur + namesz]
            cur = (cur + namesz + 3) & ~3
            desc = data[cur:cur + descsz]
            cur = (cur + descsz + 3) & ~3
            if name.rstrip(b"\0") == b"GNU" and ntype == 3:
                build_id = desc.hex()
                break
        if build_id:
            break
    return {"machine": machine, "loads": loads, "build_id": build_id}

def offset_to_va(offset, loads):
    for p_offset, p_vaddr, p_filesz, _, flags in loads:
        if p_offset <= offset < p_offset + p_filesz:
            return p_vaddr + offset - p_offset, flags
    return None, None

def find_direct_callers(data, loads, target_va):
    """Find AArch64 BL instructions whose PC-relative target equals target_va."""
    callers = []
    for p_offset, p_vaddr, p_filesz, _, flags in loads:
        if not (flags & 1):
            continue
        start = (p_offset + 3) & ~3
        end = min(p_offset + p_filesz, len(data)) & ~3
        for off in range(start, end, 4):
            insn = struct.unpack_from("<I", data, off)[0]
            if (insn & 0xFC000000) != 0x94000000:  # BL imm26
                continue
            imm26 = insn & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            pc = p_vaddr + (off - p_offset)
            if pc + (imm26 << 2) == target_va:
                callers.append((off, pc, insn))
    return callers

def index_direct_callers(data, loads):
    """Index all ARM64 BL targets in one pass instead of rescanning the ELF per target."""
    index = {}
    for p_offset, p_vaddr, p_filesz, _, flags in loads:
        if not (flags & 1):
            continue
        start = (p_offset + 3) & ~3
        end = min(p_offset + p_filesz, len(data)) & ~3
        for off in range(start, end, 4):
            insn = struct.unpack_from("<I", data, off)[0]
            if (insn & 0xFC000000) != 0x94000000:
                continue
            imm26 = insn & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            pc = p_vaddr + (off - p_offset)
            target = pc + (imm26 << 2)
            index.setdefault(target, []).append((off, pc, insn))
    return index


def print_call_context(data, loads, file_offset, radius=8):
    """Print raw ARM64 words around a direct BL call site for offline review."""
    start = max(0, file_offset - radius * 4)
    start += (file_offset - start) % 4
    end = min(len(data), file_offset + (radius + 1) * 4)
    end -= (end - start) % 4
    for off in range(start, end, 4):
        word = struct.unpack_from("<I", data, off)[0]
        va, _ = offset_to_va(off, loads)
        label = f"VA=0x{va:X}" if va is not None else "VA=?"
        marker = ">>" if off == file_offset else "  "
        print(f"      {marker} file=0x{off:X} {label} {word:08X}")


def print_disassembly_context(data, loads, file_offset, radius=20):
    """Decode a small ARM64 window around a call site with Capstone."""
    if Cs is None:
        return
    va, flags = offset_to_va(file_offset, loads)
    if va is None or not (flags & 1):
        return
    start = max(0, file_offset - radius * 4)
    start += (file_offset - start) % 4
    end = min(len(data), file_offset + (radius + 1) * 4)
    end -= (end - start) % 4
    code_va, _ = offset_to_va(start, loads)
    if code_va is None:
        return
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    print("      Disassembled ARM64 context (Capstone):")
    for insn in decoder.disasm(data[start:end], code_va):
        marker = ">>" if insn.address == va else "  "
        print(f"      {marker} 0x{insn.address:X}: {insn.mnemonic:<8} {insn.op_str}")


def main():
    callers_only = "--callers-only" in sys.argv
    args = [arg for arg in sys.argv[1:] if arg != "--callers-only"]
    if len(args) != 1:
        print("Usage: python scan_minecraft.py arm64.apk [--callers-only]")
        return 2
    try:
        data, source = read_binary(args[0])
    except Exception as e:
        print("ERROR:", e)
        return 1
    print("SOURCE:", source)
    print("SIZE:", len(data))
    print("SHA256:", hashlib.sha256(data).hexdigest())
    elf = parse_elf(data)
    if not elf:
        print("ELF: not detected (APK container or unsupported input)")
    elif "error" in elf:
        print("ELF:", elf["error"])
    else:
        arch = {183: "AArch64/ARM64", 62: "x86-64"}.get(elf["machine"], f"machine {elf['machine']}")
        print("ELF ARCH:", arch)
        print("ELF BUILD ID:", elf["build_id"] or "not present in PT_NOTE")
        print("ELF LOAD SEGMENTS:", len(elf["loads"]))
    if callers_only:
        targets = (0xA013154, 0xA013BEC, 0xA0144C4, 0xA014DEC, 0xA015704, 0xA016008)
        print("FAST MODE: indexing direct ARM64 BL callers only; signature scans and SHA256 skipped.")
        caller_index = index_direct_callers(data, elf["loads"])
        for target in targets:
            callers = caller_index.get(target, [])
            print(f"TARGET VA=0x{target:X} | Direct BL callers: {len(callers)}")
            for _, pc, insn in callers[:30]:
                print(f"  caller VA=0x{pc:X} instruction={insn:08X}")
        print("These addresses are signature matches, not yet verified hook entries.")
        return 0
    print()
    caller_index = index_direct_callers(data, elf["loads"]) if elf and "loads" in elf and elf["machine"] == 183 else {}
    for name, pattern in PATTERNS.items():
        hits = find_all(data, pattern)
        if not hits:
            print(f"{name}: NO MATCH")
            continue
        details = []
        for x in hits:
            va, flags = offset_to_va(x, elf["loads"]) if elf and "loads" in elf else (None, None)
            if va is None:
                details.append(f"file=0x{x:X} (no PT_LOAD mapping)")
            else:
                perms = "".join(c for bit, c in ((4, "R"), (2, "W"), (1, "X")) if flags & bit)
                aligned = "aligned" if x % 4 == 0 else "NOT_4_BYTE_ALIGNED"
                details.append(f"file=0x{x:X}->VA=0x{va:X} [{perms}; {aligned}]")
                if name in ("RenderChunkCoordinatorSetAllDirty", "BlockTessellatorTessellateBlockInWorld", "RenderChunkBuilderBuild", "BlockGraphicsForBlock", "RenderChunkGeometryBuild") and elf["machine"] == 183 and flags & 1:
                    # ARM64 instructions are fixed-width 4-byte words. Print a small
                    # local window for offline review; this does not claim to disassemble.
                    start = max(0, x - 32)
                    start += (x - start) % 4
                    end = min(len(data), x + 80)
                    end -= (end - start) % 4
                    print(f"  ARM64 WORDS around file offset 0x{x:X} (raw little-endian words):")
                    for off in range(start, end, 4):
                        word = struct.unpack_from("<I", data, off)[0]
                        marker = ">>" if off == x else "  "
                        addr, _ = offset_to_va(off, elf["loads"])
                        label = f"VA=0x{addr:X}" if addr is not None else "VA=?"
                        print(f"  {marker} file=0x{off:X} {label}  {word:08X}")
        print(f"{name}: " + "; ".join(details))
        if name.startswith("BlockTessellatorTessellateFace") and elf and "loads" in elf and elf["machine"] == 183:
            for x in hits:
                target, _ = offset_to_va(x, elf["loads"])
                if target is None:
                    continue
                callers = caller_index.get(target, [])
                print(f"  Direct BL callers: {len(callers)}")
                for off, pc, insn in callers[:12]:
                    print(f"    caller VA=0x{pc:X} instruction={insn:08X}")
        if name in ("RenderChunkCoordinatorSetAllDirty", "BlockTessellatorTessellateBlockInWorld", "RenderChunkBuilderBuild", "BlockGraphicsForBlock", "RenderChunkGeometryBuild") and elf and "loads" in elf and elf["machine"] == 183:
            # BlockGraphicsForBlock's reference signature intentionally points
            # 32 bytes after its prologue; report its adjusted candidate entry.
            candidate_vas = []
            for x in hits:
                va, _ = offset_to_va(x, elf["loads"])
                if va is not None:
                    candidate_vas.append(va - 32 if name == "BlockGraphicsForBlock" else va)
            for target in candidate_vas:
                callers = caller_index.get(target, [])
                print(f"  Direct BL callers of candidate VA=0x{target:X}: {len(callers)}")
                for off, pc, insn in callers[:30]:
                    print(f"    caller file=0x{off:X} VA=0x{pc:X} instruction={insn:08X}")
                # Show nearby instructions for callers in the render-code address
                # neighborhood; this helps distinguish render paths from unrelated uses.
                focused = [(off, pc, insn) for off, pc, insn in callers
                           if 0x9F00000 <= pc <= 0xA000000]
                if focused:
                    if Cs is None:
                        print("  DISASSEMBLY: Capstone not installed; run: python -m pip install capstone")
                    print(f"  Focused caller contexts in 0x9F00000-0xA000000: {len(focused)}")
                    for off, pc, insn in focused[:12]:
                        print(f"    CALL SITE VA=0x{pc:X}")
                        print_call_context(data, elf["loads"], off)
                        print_disassembly_context(data, elf["loads"], off)
    print()
    print("Send only this text report. Do NOT upload or share the APK/library.")
    print("File offsets/ELF virtual addresses are leads, not validated hook targets.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
