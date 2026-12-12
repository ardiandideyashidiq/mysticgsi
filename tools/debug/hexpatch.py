"""AArch64 hex-patch verification and unique byte-pattern context tools."""

import os
import re
import struct
import tempfile

from .extract import extract_target

HEX_STRIP_RE = re.compile(r"[\s:_-]+")

# Known big-endian instruction traps -> (little-endian hex, description)
BE_TRAPS = {
    "d503201f": ("1f2003d5", "AArch64 NOP (d503201f is BE; decodes fnmadd)"),
    "d65f03c0": ("c0035fd6", "AArch64 RET (d65f03c0 is BE)"),
    "52800000": ("00008052", "AArch64 mov w0, #0 (52800000 is BE)"),
    "52800020": ("20008052", "AArch64 mov w0, #1 (52800020 is BE)"),
    "d2800000": ("000080d2", "AArch64 mov x0, #0 (d2800000 is BE)"),
    "d2800020": ("200080d2", "AArch64 mov x0, #1 (d2800020 is BE)"),
}


def normalize_hex(hex_str: str) -> str:
    cleaned = HEX_STRIP_RE.sub("", hex_str.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Odd-length hex string: {hex_str!r}")
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex string: {hex_str!r}") from exc
    return cleaned.lower()


def swap_endian_32(hex_str: str) -> str:
    norm = normalize_hex(hex_str)
    if len(norm) % 8 != 0:
        raise ValueError("swap_endian_32 requires 4-byte (8-hex-char) words")
    out: list[str] = []
    for i in range(0, len(norm), 8):
        word = norm[i : i + 8]
        out.append(word[6:8] + word[4:6] + word[2:4] + word[0:2])
    return "".join(out)


def _capstone_decode_word(raw4: bytes, addr: int = 0) -> str | None:
    try:
        import capstone
    except ImportError:
        return None
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for insn in md.disasm(raw4, addr):
        return f"{insn.mnemonic} {insn.op_str}".strip()
    return None


def decode_aarch64_insn(word_le: int, addr: int = 0) -> str | None:
    """Decode an AArch64 little-endian 32-bit instruction."""
    cs_res = _capstone_decode_word(struct.pack("<I", word_le), addr)
    if cs_res is not None:
        return cs_res
    if word_le == 0xD503201F:
        return "nop"
    if word_le == 0xD65F03C0:
        return "ret"
    if (word_le & 0xFFE00000) == 0x52800000:
        rd = word_le & 0x1F
        imm16 = (word_le >> 5) & 0xFFFF
        return f"mov w{rd}, #{imm16}"
    if (word_le & 0xFFE00000) == 0xD2800000:
        rd = word_le & 0x1F
        imm16 = (word_le >> 5) & 0xFFFF
        return f"mov x{rd}, #{imm16}"
    if (word_le & 0xFC000000) == 0x14000000:
        imm26 = word_le & 0x3FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        return f"b {imm26 * 4:+#x}"
    if (word_le & 0xFC000000) == 0x94000000:
        imm26 = word_le & 0x3FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        return f"bl {imm26 * 4:+#x}"
    if (word_le & 0x7E000000) == 0x34000000:
        op = "cbnz" if (word_le & 0x01000000) else "cbz"
        reg_prefix = "x" if (word_le & 0x80000000) else "w"
        rt = word_le & 0x1F
        imm19 = (word_le >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        return f"{op} {reg_prefix}{rt}, {imm19 * 4:+#x}"
    if (word_le & 0x7E000000) == 0x36000000:
        op = "tbnz" if (word_le & 0x01000000) else "tbz"
        rt = word_le & 0x1F
        b5 = (word_le >> 31) & 1
        b40 = (word_le >> 19) & 0x1F
        bit = (b5 << 5) | b40
        imm14 = (word_le >> 5) & 0x3FFF
        if imm14 & (1 << 13):
            imm14 -= 1 << 14
        return f"{op} w{rt}, #{bit}, {imm14 * 4:+#x}"
    return None


def check_aarch64_hex(hex_str: str) -> dict:
    norm = normalize_hex(hex_str)
    warnings: list[str] = []
    insns: list[dict] = []

    if len(norm) % 8 != 0:
        warnings.append(
            f"Length {len(norm) // 2} bytes is not 4-byte AArch64 aligned."
        )

    for trap_hex, (le_hex, desc) in BE_TRAPS.items():
        idx = norm.find(trap_hex)
        while idx != -1:
            if idx % 8 == 0:
                warnings.append(
                    f"Byte offset {idx // 2}: found {trap_hex} -> "
                    f"possible big-endian trap! Use {le_hex} ({desc})."
                )
            idx = norm.find(trap_hex, idx + 8)

    raw = bytes.fromhex(norm)
    for off in range(0, len(raw) - 3, 4):
        word_le = struct.unpack_from("<I", raw, off)[0]
        decoded = decode_aarch64_insn(word_le, addr=off)
        if decoded is None:
            warnings.append(
                f"Byte offset {off}: {raw[off : off + 4].hex()} "
                "did not decode as a valid AArch64 instruction."
            )
        insns.append({
            "offset": off,
            "hex": raw[off : off + 4].hex(),
            "word_le": f"0x{word_le:08x}",
            "decoded": decoded or "unknown",
        })

    return {
        "hex": norm,
        "byte_length": len(raw),
        "warnings": warnings,
        "instructions": insns,
    }


def find_pattern_matches(data: bytes, pattern_hex: str) -> list[int]:
    needle = bytes.fromhex(normalize_hex(pattern_hex))
    if not needle:
        return []
    offsets: list[int] = []
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx == -1:
            break
        offsets.append(idx)
        pos = idx + 1
    return offsets


def suggest_unique_context(
    data: bytes,
    target_offset: int,
    base_len: int = 4,
    max_extra: int = 32,
    step: int = 4,
) -> tuple[int, str] | None:
    if target_offset < 0 or target_offset + base_len > len(data):
        return None
    base = data[target_offset : target_offset + base_len]
    if data.count(base) == 1:
        return target_offset, base.hex()

    for extra in range(step, max_extra + 1, step):
        # Prefer expanding backwards first, then symmetrically.
        for pre, post in ((extra, 0), (extra, extra), (0, extra)):
            start = max(0, target_offset - pre)
            end = min(len(data), target_offset + base_len + post)
            chunk = data[start:end]
            if data.count(chunk) == 1:
                return start, chunk.hex()
    return None


def find_unique_contexts(
    data: bytes,
    pattern_hex: str,
    max_extra: int = 32,
    step: int = 4,
) -> list[dict]:
    norm = normalize_hex(pattern_hex)
    base_len = len(norm) // 2
    matches = find_pattern_matches(data, norm)
    results: list[dict] = []
    for off in matches:
        unique = suggest_unique_context(
            data, off, base_len=base_len, max_extra=max_extra, step=step
        )
        results.append({
            "match_offset": off,
            "unique_offset": unique[0] if unique else None,
            "unique_hex": unique[1] if unique else None,
        })
    return results


def verify_patch_pairs(
    data: bytes,
    patches: list[tuple[str, str]],
    require_unique: bool = True,
) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    details: list[dict] = []

    working = data
    for idx, (old_raw, new_raw) in enumerate(patches):
        try:
            old_hex = normalize_hex(old_raw)
            new_hex = normalize_hex(new_raw)
        except ValueError as exc:
            errors.append(f"Pair #{idx}: {exc}")
            continue

        if len(old_hex) != len(new_hex):
            errors.append(
                f"Pair #{idx}: length mismatch "
                f"({len(old_hex) // 2}B != {len(new_hex) // 2}B)"
            )
            continue

        old_chk = check_aarch64_hex(old_hex)
        chk = check_aarch64_hex(new_hex)
        for w in chk["warnings"]:
            warnings.append(f"Pair #{idx} (new): {w}")

        old_bytes = bytes.fromhex(old_hex)
        new_bytes = bytes.fromhex(new_hex)
        offsets = find_pattern_matches(working, old_hex)
        count = len(offsets)

        ok = True
        if count == 0:
            ok = False
            errors.append(
                f"Pair #{idx}: pattern {old_hex} not found in target"
            )
        elif require_unique and count > 1:
            ok = False
            offs_str = ", ".join(hex(o) for o in offsets[:5])
            errors.append(
                f"Pair #{idx}: pattern {old_hex} matched {count} times "
                f"({offs_str}); expand context for uniqueness"
            )
        else:
            working = working.replace(old_bytes, new_bytes)

        details.append({
            "index": idx,
            "old": old_hex,
            "new": new_hex,
            "old_insns": [i["decoded"] for i in old_chk["instructions"]],
            "new_insns": [i["decoded"] for i in chk["instructions"]],
            "matches": count,
            "offsets": [hex(o) for o in offsets[:10]],
            "ok": ok,
        })

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "pairs": details,
        "patched_size": len(working),
    }


def verify_patches_on_source(
    source: str,
    patches: list[tuple[str, str]],
    target_path: str | None = None,
    require_unique: bool = True,
) -> dict:
    if target_path is None:
        if not os.path.isfile(source):
            raise FileNotFoundError(f"File not found: {source}")
        with open(source, "rb") as f:
            data = f.read()
        return verify_patch_pairs(data, patches, require_unique=require_unique)

    with tempfile.TemporaryDirectory(prefix="patch_ver_") as tmp:
        out_bin = os.path.join(tmp, os.path.basename(target_path))
        if not extract_target(source, target_path, out_bin):
            raise FileNotFoundError(
                f"Could not extract {target_path!r} from {source!r}"
            )
        with open(out_bin, "rb") as f:
            data = f.read()
        return verify_patch_pairs(data, patches, require_unique=require_unique)
