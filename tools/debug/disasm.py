"""Disassembly and ELF inspection helpers for AArch64/ARM binaries."""

import os
import shutil
import struct
import subprocess

ARCH_NAMES = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
}

AARCH64_OBJDUMPS = (
    "aarch64-linux-gnu-objdump",
    "llvm-objdump",
    "objdump",
)
ARM_OBJDUMPS = (
    "arm-linux-gnueabihf-objdump",
    "arm-linux-gnueabi-objdump",
    "llvm-objdump",
    "objdump",
)


def find_objdump(arch: str = "aarch64") -> str | None:
    candidates = ARM_OBJDUMPS if arch == "arm" else AARCH64_OBJDUMPS
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    return None


def inspect_elf(data: bytes) -> dict | None:
    """Parse ELF32/ELF64 headers, PT_LOAD segments, and symbols."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 2:
        if len(data) < 64:
            return None
        e_machine = struct.unpack_from(endian + "H", data, 18)[0]
        e_entry, e_phoff, e_shoff = struct.unpack_from(
            endian + "QQQ", data, 24
        )
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(endian + "HHHHH", data, 54)
        )
    else:
        e_machine = struct.unpack_from(endian + "H", data, 18)[0]
        e_entry, e_phoff, e_shoff = struct.unpack_from(
            endian + "III", data, 24
        )
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(endian + "HHHHH", data, 42)
        )

    loads: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if ei_class == 2 and e_phentsize >= 56:
            p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
                endian + "IIQQQQ", data, off
            )
        elif ei_class == 1 and e_phentsize >= 32:
            p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
                endian + "IIIII", data, off
            )
        else:
            continue
        if p_type == 1:
            loads.append((p_vaddr, p_vaddr + p_filesz, p_offset))

    sections: list[dict] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            break
        if ei_class == 2 and e_shentsize >= 64:
            sh = struct.unpack_from(endian + "IIQQQQIIQQ", data, off)
        elif ei_class == 1 and e_shentsize >= 40:
            sh = struct.unpack_from(endian + "IIIIIIIIII", data, off)
        else:
            continue
        sections.append({
            "name_off": sh[0],
            "type": sh[1],
            "flags": sh[2],
            "addr": sh[3],
            "offset": sh[4],
            "size": sh[5],
            "link": sh[6],
            "entsize": sh[9],
        })

    shstrtab = b""
    if 0 <= e_shstrndx < len(sections):
        ss = sections[e_shstrndx]
        shstrtab = data[ss["offset"] : ss["offset"] + ss["size"]]

    for sec in sections:
        end = shstrtab.find(b"\x00", sec["name_off"])
        if end != -1:
            sec["name"] = shstrtab[sec["name_off"] : end].decode(
                "ascii", errors="replace"
            )
        else:
            sec["name"] = ""

    symbols: list[dict] = []
    for sec in sections:
        if sec["type"] not in (2, 11):
            continue
        entsize = sec["entsize"]
        link = sec["link"]
        if link >= len(sections):
            continue
        min_ent = 24 if ei_class == 2 else 16
        if entsize < min_ent:
            continue
        str_sec = sections[link]
        strtab = data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
        end_pos = min(sec["offset"] + sec["size"], len(data))
        for pos in range(sec["offset"], end_pos - entsize + 1, entsize):
            if ei_class == 2:
                st_name, _, _, st_shndx, st_value, st_size = (
                    struct.unpack_from(endian + "IBBHQQ", data, pos)
                )
            else:
                st_name, st_value, st_size, _, _, st_shndx = (
                    struct.unpack_from(endian + "IIIBBH", data, pos)
                )
            if st_shndx == 0 or st_value == 0:
                continue
            end = strtab.find(b"\x00", st_name)
            if end == -1 or st_name >= len(strtab):
                continue
            name = strtab[st_name:end].decode("ascii", errors="replace")
            if not name:
                continue
            foff = vaddr_to_offset(loads, st_value)
            symbols.append({
                "name": name,
                "vaddr": st_value,
                "offset": foff,
                "size": st_size,
            })

    return {
        "bits": 64 if ei_class == 2 else 32,
        "endian": "little" if ei_data == 1 else "big",
        "arch": ARCH_NAMES.get(e_machine, f"machine_{e_machine}"),
        "entry": e_entry,
        "loads": loads,
        "sections": sections,
        "symbols": symbols,
    }


def vaddr_to_offset(
    loads: list[tuple[int, int, int]], vaddr: int
) -> int | None:
    for start, stop, p_off in loads:
        if start <= vaddr < stop:
            return p_off + (vaddr - start)
    return None


def offset_to_vaddr(
    loads: list[tuple[int, int, int]], offset: int
) -> int | None:
    for start, stop, p_off in loads:
        size = stop - start
        if p_off <= offset < p_off + size:
            return start + (offset - p_off)
    return None


def find_strings(
    data: bytes, needle: str, max_hits: int = 50
) -> list[tuple[int, str]]:
    raw = needle.encode("utf-8")
    hits: list[tuple[int, str]] = []
    pos = 0
    while len(hits) < max_hits:
        idx = data.find(raw, pos)
        if idx == -1:
            break
        start = idx
        while start > 0 and 32 <= data[start - 1] < 127 and idx - start < 128:
            start -= 1
        end = idx + len(raw)
        while end < len(data) and 32 <= data[end] < 127 and end - idx < 256:
            end += 1
        snippet = data[start:end].decode("utf-8", errors="replace")
        hits.append((idx, snippet))
        pos = idx + len(raw)
    return hits


def find_aarch64_string_xrefs(
    data: bytes, elf: dict, target_vaddr: int, max_hits: int = 20
) -> list[int]:
    """Find ADRP+ADD pairs in executable sections referencing target_vaddr."""
    if elf["arch"] != "aarch64" or elf["endian"] != "little":
        return []
    target_page = target_vaddr & ~0xFFF
    target_pageoff = target_vaddr & 0xFFF
    hits: list[int] = []

    for sec in elf["sections"]:
        # SHF_EXECINSTR == 0x4
        if not (sec["flags"] & 0x4):
            continue
        off0 = sec["offset"]
        vaddr0 = sec["addr"]
        size = sec["size"]
        if off0 + size > len(data):
            continue
        limit = size - 8
        for rel in range(0, limit + 1, 4):
            insn1 = struct.unpack_from("<I", data, off0 + rel)[0]
            # ADRP: op=1 (bit 31), bits[28:24]=10000 -> mask 0x9F000000
            if (insn1 & 0x9F000000) != 0x90000000:
                continue
            rd = insn1 & 0x1F
            immlo = (insn1 >> 29) & 0x3
            immhi = (insn1 >> 5) & 0x7FFFF
            imm21 = (immhi << 2) | immlo
            if imm21 & (1 << 20):
                imm21 -= 1 << 21
            pc = vaddr0 + rel
            page = (pc & ~0xFFF) + (imm21 << 12)
            if page != target_page:
                continue
            insn2 = struct.unpack_from("<I", data, off0 + rel + 4)[0]
            # ADD (immediate, 64-bit, shift=0):
            # (insn & 0xFFC00000) == 0x91000000
            if (insn2 & 0xFFC00000) != 0x91000000:
                continue
            rn2 = (insn2 >> 5) & 0x1F
            imm12 = (insn2 >> 10) & 0xFFF
            if rn2 == rd and imm12 == target_pageoff:
                hits.append(pc)
                if len(hits) >= max_hits:
                    return hits
    return hits


def disassemble_bytes_capstone(
    code: bytes,
    start_vaddr: int,
    arch: str = "aarch64",
    endian: str = "little",
) -> str | None:
    try:
        import capstone
    except ImportError:
        return None

    mode_end = (
        capstone.CS_MODE_BIG_ENDIAN
        if endian == "big"
        else capstone.CS_MODE_LITTLE_ENDIAN
    )
    if arch == "aarch64":
        cs_arch, cs_mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
    elif arch == "arm":
        cs_arch, cs_mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
    elif arch == "x86_64":
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
    elif arch == "x86":
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
    else:
        return None

    md = capstone.Cs(cs_arch, cs_mode | mode_end)
    md.skipdata = True
    lines: list[str] = []
    for insn in md.disasm(code, start_vaddr):
        raw_hex = insn.bytes.hex()
        op = f" {insn.op_str}" if insn.op_str else ""
        lines.append(
            f"{insn.address:8x}:  {raw_hex:<10}  {insn.mnemonic}{op}"
        )
    return "\n".join(lines)


def disassemble_range(
    filepath: str,
    start_vaddr: int,
    stop_vaddr: int,
    arch: str = "aarch64",
    objdump_path: str | None = None,
    endian: str = "little",
    loads: list[tuple[int, int, int]] | None = None,
) -> str:
    start_vaddr = max(0, start_vaddr)
    stop_vaddr = max(start_vaddr, stop_vaddr)

    if objdump_path is None and loads:
        for p_start, p_stop, p_off in loads:
            ov_start = max(start_vaddr, p_start)
            ov_stop = min(stop_vaddr, p_stop)
            if ov_start < ov_stop:
                foff = p_off + (ov_start - p_start)
                size = ov_stop - ov_start
                with open(filepath, "rb") as f:
                    f.seek(foff)
                    code = f.read(size)
                cs_out = disassemble_bytes_capstone(
                    code, ov_start, arch=arch, endian=endian
                )
                if cs_out is not None:
                    return cs_out

    tool = objdump_path or find_objdump(arch)
    if not tool:
        raise RuntimeError(
            "No disassembler available (capstone not installed and no objdump "
            "found)"
        )
    cmd = [
        tool,
        "-d",
        f"--start-address={hex(start_vaddr)}",
        f"--stop-address={hex(stop_vaddr)}",
        filepath,
    ]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, errors="replace"
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{os.path.basename(tool)} failed (rc={proc.returncode}): "
            f"{proc.stderr.strip()}"
        )
    return proc.stdout


def disassemble_around(
    filepath: str,
    symbol: str | None = None,
    offset: int | None = None,
    vaddr: int | None = None,
    string: str | None = None,
    before: int = 0x20,
    after: int = 0x80,
    objdump_path: str | None = None,
) -> dict:
    with open(filepath, "rb") as f:
        data = f.read()
    elf = inspect_elf(data)
    if elf is None:
        raise ValueError(f"{filepath} is not a valid ELF binary")

    arch = elf["arch"]
    loads = elf["loads"]
    results: list[dict] = []

    if symbol is not None:
        exact = [s for s in elf["symbols"] if s["name"] == symbol]
        matches = exact or [
            s for s in elf["symbols"] if symbol in s["name"]
        ]
        for sym in matches[:5]:
            va = sym["vaddr"]
            text = disassemble_range(
                filepath,
                va - before,
                va + after,
                arch,
                objdump_path,
                endian=elf["endian"],
                loads=loads,
            )
            results.append({
                "kind": "symbol",
                "label": sym["name"],
                "vaddr": va,
                "offset": sym["offset"],
                "disasm": text,
            })

    elif vaddr is not None or offset is not None:
        if vaddr is not None:
            va = vaddr
            foff = vaddr_to_offset(loads, va)
        else:
            foff = offset
            va = offset_to_vaddr(loads, foff) if foff is not None else None
            if va is None:
                raise ValueError(
                    f"File offset {hex(foff)} is outside PT_LOAD segments"
                )
        text = disassemble_range(
            filepath,
            va - before,
            va + after,
            arch,
            objdump_path,
            endian=elf["endian"],
            loads=loads,
        )
        results.append({
            "kind": "address",
            "label": hex(va),
            "vaddr": va,
            "offset": foff,
            "disasm": text,
        })

    elif string is not None:
        str_hits = find_strings(data, string)
        for foff, snippet in str_hits[:10]:
            va = offset_to_vaddr(loads, foff)
            xrefs = (
                find_aarch64_string_xrefs(data, elf, va)
                if va is not None
                else []
            )
            xref_disasm = []
            for x_va in xrefs[:3]:
                xref_disasm.append({
                    "vaddr": x_va,
                    "offset": vaddr_to_offset(loads, x_va),
                    "disasm": disassemble_range(
                        filepath,
                        x_va - before,
                        x_va + after,
                        arch,
                        objdump_path,
                        endian=elf["endian"],
                        loads=loads,
                    ),
                })
            results.append({
                "kind": "string",
                "label": snippet,
                "offset": foff,
                "vaddr": va,
                "xrefs": xref_disasm,
            })

    return {
        "file": filepath,
        "arch": arch,
        "bits": elf["bits"],
        "endian": elf["endian"],
        "results": results,
    }
