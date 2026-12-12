import glob
import hashlib
import io
import os
import struct
import tempfile
import zipfile
import zlib

import fsops
from tools.fs.ext4 import Ext4Error, Ext4Filesystem

from .binary import patch_elf_symbol
from .context import PatchContext

# apex-relative path -> (staged path under system/, mode, hexpatch pairs,
# optional ELF symbol to stub with `return 0`)
BpfFilePatch = tuple[str, int, tuple[tuple[str, str], ...], str | None]
BpfPatchSet = dict[str, BpfFilePatch]


def apply_bpf_patches(
    data: bytes, patches: tuple[tuple[str, str], ...]
) -> bytes | None:
    """Apply hexpatch pairs to data, or None if any pattern is absent."""
    patched = data
    for old_hex, new_hex in patches:
        old = bytes.fromhex(old_hex)
        if old not in patched:
            return None
        patched = patched.replace(old, bytes.fromhex(new_hex))
    return patched


def extract_tethering_apex_payload(apex_path: str, out_img: str) -> bool:
    try:
        with zipfile.ZipFile(apex_path, "r") as zf:
            names = set(zf.namelist())
            if "apex_payload.img" in names:
                with zf.open("apex_payload.img") as src, open(
                    out_img, "wb"
                ) as dst:
                    dst.write(src.read())
                return True
            if "original_apex" in names:
                with zipfile.ZipFile(
                    io.BytesIO(zf.read("original_apex")), "r"
                ) as inner:
                    if "apex_payload.img" not in inner.namelist():
                        return False
                    with inner.open("apex_payload.img") as src, open(
                        out_img, "wb"
                    ) as dst:
                        dst.write(src.read())
                    return True
    except (OSError, zipfile.BadZipFile):
        return False
    return False


def prepare_tethering_bpf_compat(
    ctx: PatchContext, patch_set: BpfPatchSet
) -> bool:
    """Stage hexpatched copies of tethering APEX binaries into system/.

    Binaries are patched at build time from the ROM's own tethering APEX;
    a device-specific init rc bind-mounts them over the APEX at runtime,
    so targets that never trigger those mounts run the stock binaries.
    Fail-soft: a missing APEX or unmatched pattern stages nothing.
    """
    system = ctx.system_root()
    apex_dir = os.path.join(system, "apex")
    candidates = sorted(
        glob.glob(os.path.join(apex_dir, "*android.tethering*.apex"))
    )
    if not candidates:
        return False

    with tempfile.TemporaryDirectory(prefix="tethering_bpf_") as tmp:
        payload_img = os.path.join(tmp, "apex_payload.img")
        if not extract_tethering_apex_payload(candidates[0], payload_img):
            return False

        staged: list[tuple[str, str, int]] = []
        try:
            with Ext4Filesystem(payload_img) as ext4:
                for apex_rel, (sys_rel, mode, patches, stub_sym) in (
                    patch_set.items()
                ):
                    inode = ext4.lookup(apex_rel)
                    if not inode or not inode.is_file:
                        ctx.log(
                            f"tethering bpf compat: {apex_rel} missing "
                            "in APEX, skipping"
                        )
                        return False
                    tmp_bin = os.path.join(
                        tmp, os.path.basename(sys_rel)
                    )
                    with open(tmp_bin, "wb") as out_f:
                        ext4.write_file(inode, out_f)
                    with open(tmp_bin, "rb") as chk_f:
                        patched = apply_bpf_patches(chk_f.read(), patches)
                    if patched is None:
                        ctx.log(
                            f"tethering bpf compat: pattern not found "
                            f"in {apex_rel}, skipping"
                        )
                        return False
                    with open(tmp_bin, "wb") as out_f:
                        out_f.write(patched)
                    if stub_sym and not patch_elf_symbol(
                        ctx, tmp_bin, stub_sym, "00008052c0035fd6"
                    ):
                        return False
                    staged.append(
                        (tmp_bin, os.path.join(system, sys_rel), mode)
                    )
        except (OSError, Ext4Error) as e:
            ctx.log(f"tethering bpf compat: cannot read APEX ({e})")
            return False

        for src_path, dst_path, mode in staged:
            os.makedirs(os.path.dirname(dst_path), exist_ok=True)
            fsops.copy_file(src_path, dst_path)
            os.chmod(dst_path, mode)
    return True


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _dex_string(buf: bytes, string_ids_off: int, idx: int) -> str:
    off = struct.unpack_from("<I", buf, string_ids_off + idx * 4)[0]
    _, pos = _read_uleb128(buf, off)
    end = buf.index(0, pos)
    return buf[pos:end].decode("utf-8", "replace")


def patch_dex_method_insns(
    dex_bytes: bytes,
    class_desc: str,
    method_name: str,
    new_insns: bytes,
    old_insns: bytes | None = None,
) -> bytes | None:
    """Replace method bytecode (or a unique sub-sequence) and fix checksums."""
    if (
        len(dex_bytes) < 112
        or dex_bytes[:4] != b"dex\n"
        or len(new_insns) % 2 != 0
    ):
        return None
    str_off = struct.unpack_from("<I", dex_bytes, 60)[0]
    type_off = struct.unpack_from("<I", dex_bytes, 68)[0]
    meth_off = struct.unpack_from("<I", dex_bytes, 92)[0]
    cls_cnt, cls_off = struct.unpack_from("<II", dex_bytes, 96)

    for i in range(cls_cnt):
        c_idx, _, _, _, _, _, data_off, _ = struct.unpack_from(
            "<8I", dex_bytes, cls_off + i * 32
        )
        t_str = struct.unpack_from("<I", dex_bytes, type_off + c_idx * 4)[0]
        if _dex_string(dex_bytes, str_off, t_str) != class_desc:
            continue
        if data_off == 0:
            return None
        pos = data_off
        sf, pos = _read_uleb128(dex_bytes, pos)
        if_, pos = _read_uleb128(dex_bytes, pos)
        dm, pos = _read_uleb128(dex_bytes, pos)
        vm, pos = _read_uleb128(dex_bytes, pos)
        for _ in range(sf + if_):
            _, pos = _read_uleb128(dex_bytes, pos)
            _, pos = _read_uleb128(dex_bytes, pos)
        m_idx = 0
        for j in range(dm + vm):
            if j == dm:
                m_idx = 0
            diff, pos = _read_uleb128(dex_bytes, pos)
            m_idx += diff
            _, pos = _read_uleb128(dex_bytes, pos)
            code_off, pos = _read_uleb128(dex_bytes, pos)
            _, _, name_idx = struct.unpack_from(
                "<HHI", dex_bytes, meth_off + m_idx * 8
            )
            if _dex_string(dex_bytes, str_off, name_idx) != method_name:
                continue
            if code_off == 0:
                return None
            insns_size = struct.unpack_from("<I", dex_bytes, code_off + 12)[0]
            end = code_off + 16 + insns_size * 2
            out = bytearray(dex_bytes)
            if old_insns is not None:
                if len(old_insns) != len(new_insns):
                    return None
                body = bytes(out[code_off + 16 : end])
                if body.count(old_insns) != 1:
                    continue
                rel = body.index(old_insns)
                out[code_off + 16 + rel : code_off + 16 + rel + len(new_insns)] = (
                    new_insns
                )
            else:
                if insns_size * 2 < len(new_insns):
                    return None
                out[code_off + 16 : end] = new_insns + b"\x00" * (
                    insns_size * 2 - len(new_insns)
                )
            out[12:32] = hashlib.sha1(out[32:]).digest()
            struct.pack_into(
                "<I", out, 8, zlib.adler32(out[12:]) & 0xFFFFFFFF
            )
            return bytes(out)
    return None


def patch_dex_method_return_false(
    dex_bytes: bytes, class_desc: str, method_name: str
) -> bytes | None:
    """Rewrite a boolean DEX method body to `const/4 v0, 0x0; return v0`."""
    return patch_dex_method_insns(
        dex_bytes, class_desc, method_name, b"\x12\x00\x0f\x00"
    )


def patch_jar_method_insns(
    jar_bytes: bytes,
    class_desc: str,
    method_name: str,
    new_insns: bytes,
    old_insns: bytes | None = None,
) -> bytes | None:
    """Patch classes*.dex inside a JAR at class_desc->method_name."""
    src_buf = io.BytesIO(jar_bytes)
    dst_buf = io.BytesIO()
    patched = False
    with zipfile.ZipFile(src_buf, "r") as zin, zipfile.ZipFile(
        dst_buf, "w"
    ) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if (
                not patched
                and info.filename.startswith("classes")
                and info.filename.endswith(".dex")
            ):
                cand = patch_dex_method_insns(
                    data, class_desc, method_name, new_insns, old_insns
                )
                if cand is not None:
                    data = cand
                    patched = True
            out_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            out_info.compress_type = info.compress_type
            out_info.external_attr = info.external_attr
            if info.compress_type == zipfile.ZIP_STORED:
                # ART mmap-loads uncompressed DEX entries and rejects
                # JARs whose Stored DEX data is not 4-byte aligned.
                hdr_end = (
                    dst_buf.tell() + 30 + len(info.filename.encode("utf-8"))
                )
                out_info.extra = b"\x00" * ((-hdr_end) % 4)
            zout.writestr(out_info, data)
    if not patched:
        return None
    return dst_buf.getvalue()


def patch_jar_method_return_false(
    jar_bytes: bytes, class_desc: str, method_name: str
) -> bytes | None:
    """Patch classes*.dex inside a JAR so class_desc->method_name returns false."""
    return patch_jar_method_insns(
        jar_bytes, class_desc, method_name, b"\x12\x00\x0f\x00"
    )


def prepare_tethering_jar_compat(
    ctx: PatchContext,
    apex_rel: str,
    sys_rel: str,
    class_desc: str,
    method_name: str,
) -> bool:
    """Stage a DEX-patched JAR from the ROM's tethering APEX into system/."""
    system = ctx.system_root()
    candidates = sorted(
        glob.glob(os.path.join(system, "apex", "*android.tethering*.apex"))
    )
    if not candidates:
        return False

    with tempfile.TemporaryDirectory(prefix="tethering_jar_") as tmp:
        payload_img = os.path.join(tmp, "apex_payload.img")
        if not extract_tethering_apex_payload(candidates[0], payload_img):
            return False
        try:
            with Ext4Filesystem(payload_img) as ext4:
                inode = ext4.lookup(apex_rel)
                if not inode or not inode.is_file:
                    ctx.log(
                        f"tethering jar compat: {apex_rel} missing in APEX"
                    )
                    return False
                raw_buf = io.BytesIO()
                ext4.write_file(inode, raw_buf)
        except (OSError, Ext4Error) as e:
            ctx.log(f"tethering jar compat: cannot read APEX ({e})")
            return False

        patched = patch_jar_method_return_false(
            raw_buf.getvalue(), class_desc, method_name
        )
        if patched is None:
            ctx.log(
                f"tethering jar compat: {class_desc}->{method_name} "
                f"not found in {apex_rel}"
            )
            return False
        tmp_jar = os.path.join(tmp, os.path.basename(sys_rel))
        with open(tmp_jar, "wb") as f:
            f.write(patched)
        dst_path = os.path.join(system, sys_rel)
        os.makedirs(os.path.dirname(dst_path), exist_ok=True)
        fsops.copy_file(tmp_jar, dst_path)
        os.chmod(dst_path, 0o644)
    return True
