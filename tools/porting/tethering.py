import glob
import hashlib
import io
import os
import struct
import subprocess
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
    fast_helper = fsops._find_fast_helper()
    if fast_helper:
        res = subprocess.run(
            [
                fast_helper,
                "extract-apex-payload",
                "--apex",
                apex_path,
                "--output",
                out_img,
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return True
        if res.returncode == 4:
            return False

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
        fast_helper = fsops._find_fast_helper()
        if fast_helper:
            import subprocess

            all_ok = True
            for apex_rel, (sys_rel, mode, patches, stub_sym) in (
                patch_set.items()
            ):
                tmp_bin = os.path.join(tmp, os.path.basename(sys_rel))
                res = subprocess.run(
                    [
                        fast_helper,
                        "ext4-cat",
                        "--image",
                        payload_img,
                        "--path",
                        apex_rel,
                        "--output",
                        tmp_bin,
                    ],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    erofs_path = "/" + apex_rel.lstrip("/")
                    with open(tmp_bin, "wb") as erofs_out:
                        res = subprocess.run(
                            [
                                fast_helper,
                                "erofs-cat",
                                "--image",
                                payload_img,
                                "--path",
                                erofs_path,
                            ],
                            stdout=erofs_out,
                            stderr=subprocess.PIPE,
                        )
                if res.returncode != 0:
                    all_ok = False
                    break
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
                staged.append((tmp_bin, os.path.join(system, sys_rel), mode))
        else:
            all_ok = False

        if not all_ok:
            staged.clear()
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


def _dex_str_bytes(buf: bytes, string_ids_off: int, idx: int) -> bytes:
    off = struct.unpack_from("<I", buf, string_ids_off + idx * 4)[0]
    _, pos = _read_uleb128(buf, off)
    end = buf.index(0, pos)
    return buf[pos:end]


def _dex_string(buf: bytes, string_ids_off: int, idx: int) -> str:
    return _dex_str_bytes(buf, string_ids_off, idx).decode("utf-8", "replace")


def _find_dex_str_idx(
    buf: bytes, str_cnt: int, str_off: int, target: bytes
) -> int | None:
    lo, hi = 0, str_cnt
    while lo < hi:
        mid = (lo + hi) // 2
        val = _dex_str_bytes(buf, str_off, mid)
        if val < target:
            lo = mid + 1
        elif val > target:
            hi = mid
        else:
            return mid
    return None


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
    str_cnt, str_off = struct.unpack_from("<II", dex_bytes, 56)
    type_cnt, type_off = struct.unpack_from("<II", dex_bytes, 64)
    meth_off = struct.unpack_from("<I", dex_bytes, 92)[0]
    cls_cnt, cls_off = struct.unpack_from("<II", dex_bytes, 96)

    cls_str_idx = _find_dex_str_idx(
        dex_bytes, str_cnt, str_off, class_desc.encode("utf-8")
    )
    name_str_idx = _find_dex_str_idx(
        dex_bytes, str_cnt, str_off, method_name.encode("utf-8")
    )
    if cls_str_idx is None or name_str_idx is None:
        return None

    target_type_idx = None
    for tid in range(type_cnt):
        if struct.unpack_from("<I", dex_bytes, type_off + tid * 4)[0] == cls_str_idx:
            target_type_idx = tid
            break
    if target_type_idx is None:
        return None

    for i in range(cls_cnt):
        c_idx, _, _, _, _, _, data_off, _ = struct.unpack_from(
            "<8I", dex_bytes, cls_off + i * 32
        )
        if c_idx != target_type_idx:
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
            if name_idx != name_str_idx:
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


def patch_jar_methods_insns(
    jar_bytes: bytes,
    patches: list[tuple[str, str, bytes, bytes | None]],
) -> bytes | None:
    """Batch-patch classes*.dex inside a JAR in a single pass."""
    fast_helper = fsops._find_fast_helper()
    if fast_helper:
        with tempfile.TemporaryDirectory(prefix="jar_patch_") as tmp:
            in_jar = os.path.join(tmp, "in.jar")
            out_jar = os.path.join(tmp, "out.jar")
            with open(in_jar, "wb") as f:
                f.write(jar_bytes)
            cmd = [fast_helper, "patch-jar", "--input", in_jar, "--output", out_jar]
            for cls_desc, meth, new_i, old_i in patches:
                spec = f"{cls_desc}:{meth}:{new_i.hex()}"
                if old_i is not None:
                    spec += f":{old_i.hex()}"
                cmd += ["--patch", spec]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode == 0 and os.path.isfile(out_jar):
                with open(out_jar, "rb") as f:
                    return f.read()
            if res.returncode == 4:
                return None

    src_buf = io.BytesIO(jar_bytes)
    dst_buf = io.BytesIO()
    fast_helper = fsops._find_fast_helper()
    patched_dex: dict[str, bytes] = {}
    any_patched = False

    with zipfile.ZipFile(src_buf, "r") as zin:
        infos = zin.infolist()
        dex_infos = [
            info
            for info in infos
            if info.filename.startswith("classes")
            and info.filename.endswith(".dex")
        ]
        if fast_helper and dex_infos:
            with tempfile.TemporaryDirectory(prefix="dex_patch_") as tmp:
                cmd = [fast_helper, "patch-dex"]
                dex_paths: list[tuple[str, str]] = []
                for info in dex_infos:
                    p = os.path.join(tmp, info.filename)
                    with open(p, "wb") as f:
                        f.write(zin.read(info.filename))
                    cmd += ["--dex", p]
                    dex_paths.append((info.filename, p))
                for cls_desc, meth, new_i, old_i in patches:
                    spec = f"{cls_desc}:{meth}:{new_i.hex()}"
                    if old_i is not None:
                        spec += f":{old_i.hex()}"
                    cmd += ["--patch", spec]
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode == 0:
                    changed_set = {
                        line.strip()
                        for line in res.stdout.splitlines()
                        if line.strip()
                    }
                    for fname, p in dex_paths:
                        if p in changed_set:
                            with open(p, "rb") as f:
                                patched_dex[fname] = f.read()
                            any_patched = True

        with zipfile.ZipFile(dst_buf, "w") as zout:
            for info in infos:
                if info.filename in patched_dex:
                    data = patched_dex[info.filename]
                else:
                    data = zin.read(info.filename)
                    if (
                        not fast_helper
                        and info.filename.startswith("classes")
                        and info.filename.endswith(".dex")
                    ):
                        for cls_desc, meth, new_i, old_i in patches:
                            cand = patch_dex_method_insns(
                                data, cls_desc, meth, new_i, old_i
                            )
                            if cand is not None:
                                data = cand
                                any_patched = True
                out_info = zipfile.ZipInfo(
                    info.filename, date_time=info.date_time
                )
                out_info.compress_type = info.compress_type
                out_info.external_attr = info.external_attr
                if info.compress_type == zipfile.ZIP_STORED:
                    # ART mmap-loads uncompressed DEX entries and rejects
                    # JARs whose Stored DEX data is not 4-byte aligned.
                    hdr_end = (
                        dst_buf.tell()
                        + 30
                        + len(info.filename.encode("utf-8"))
                    )
                    out_info.extra = b"\x00" * ((-hdr_end) % 4)
                zout.writestr(out_info, data)
    if not any_patched:
        return None
    return dst_buf.getvalue()


def patch_jar_method_insns(
    jar_bytes: bytes,
    class_desc: str,
    method_name: str,
    new_insns: bytes,
    old_insns: bytes | None = None,
) -> bytes | None:
    """Patch classes*.dex inside a JAR at class_desc->method_name."""
    return patch_jar_methods_insns(
        jar_bytes, [(class_desc, method_name, new_insns, old_insns)]
    )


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
        raw_bytes: bytes | None = None
        fast_helper = fsops._find_fast_helper()
        if fast_helper:
            import subprocess

            tmp_jar = os.path.join(tmp, "apex_jar.jar")
            res = subprocess.run(
                [
                    fast_helper,
                    "ext4-cat",
                    "--image",
                    payload_img,
                    "--path",
                    apex_rel,
                    "--output",
                    tmp_jar,
                ],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0 and os.path.isfile(tmp_jar):
                with open(tmp_jar, "rb") as jf:
                    raw_bytes = jf.read()
        if raw_bytes is None:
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
                    raw_bytes = raw_buf.getvalue()
            except (OSError, Ext4Error) as e:
                ctx.log(f"tethering jar compat: cannot read APEX ({e})")
                return False

        patched = patch_jar_method_return_false(
            raw_bytes, class_desc, method_name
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


_PKB110_BPF_HEXPATCHES: BpfPatchSet = {
    "bin/netbpfload": (
        "bin/netbpfload_pkb110",
        0o755,
        (
            # "Android 25Q2 requires kernel 5.4." gate: NOP tbz w0, #0.
            (
                "a000805281008052e2031f2abe060094e0160036",
                "a000805281008052e2031f2abe0600941f2003d5",
            ),
            # Non-optional prog load failure: unconditional b 0xc824.
            (
                "f73740f968034bb868c7ff363c008052",
                "f73740f968034bb83bfeff173c008052",
            ),
            # isAtLeast25Q2 flag store (api>35): NOP strb w12, [x13, #0x7c].
            (
                "28d101396ae10139acf10139c81640f9",
                "28d101396ae101391f2003d5c81640f9",
            ),
            # Shared failure epilogue: jump to done path (0xdb38) which sets
            # bpf.progs_loaded=1 and exits 0 instead of returning 1.
            (
                "c00080529718009420008052681740f9",
                "c000805297180094b4feff17681740f9",
            ),
            # Critical-failure path: skip sleep(20) and jump to 0xe068 -> done.
            (
                "8002805288170094fb2f40f94000805218feff17",
                "1f2003d51f2003d5fb2f40f90000805217feff17",
            ),
            # Transfer-of-control execve calls (uprobestatsbpfload,
            # /system/bin/bpfloader): NOP so execution falls into exit-0 path.
            (
                "e02b803d77170094a2ffffb0",
                "e02b803d1f2003d5a2ffffb0",
            ),
            (
                "e02b803d681700949b160094",
                "e02b803d1f2003d59b160094",
            ),
        ),
        None,
    ),
    "lib64/libnetd_updatable.so": (
        "lib64/libnetd_updatable_pkb110.so",
        0o644,
        (
            # "25Q2+ platform with kernel version < 5.4.0 is unsupported": NOP.
            (
                "687a40b989c27e111f01096bc9430054",
                "687a40b989c27e111f01096b1f2003d5",
            ),
            # isAtLeast25Q2 flag store: NOP strb w10, [x13, #0x68].
            (
                "ead79f1a6d0000908bc1013928d10139aaa10139",
                "ead79f1a6d0000908bc1013928d101391f2003d5",
            ),
        ),
        None,
    ),
}

_PKB110_NETD_HEXPATCHES = (
    # netd: keep running if libnetd_updatable_init fails on <5.4 kernels.
    (
        "c00080524d050194200080529b070194",
        "c00080524d050194200080521f2003d5",
    ),
)

_PKB110_X670_RC = (
    "on post-fs-data && property:ro.product.vendor.device=Infinix-X670\n"
    "    mount none /system/bin/netbpfload_pkb110 "
    "/apex/com.android.tethering/bin/netbpfload bind\n"
    "    mount none /system/lib64/libnetd_updatable_pkb110.so "
    "/apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
)


def apply_pkb110_bpf_compat(ctx: PatchContext) -> None:
    """Stage 4.19-kernel tethering BPF compat for PKB110 on Infinix-X670."""
    if not ctx.is_android_at_least(16):
        return
    if not prepare_tethering_bpf_compat(ctx, _PKB110_BPF_HEXPATCHES):
        return

    system = ctx.system_root()
    netd_path = os.path.join(system, "bin", "netd")
    try:
        with open(netd_path, "rb") as f:
            patched = apply_bpf_patches(f.read(), _PKB110_NETD_HEXPATCHES)
        if patched is not None:
            with open(netd_path, "wb") as f:
                f.write(patched)
    except OSError as e:
        ctx.log(f"netd patch: cannot read {netd_path} ({e})")

    cil_path = os.path.join(system, "etc/selinux/plat_sepolicy.cil")
    cil_rules = (
        "(allow init bpfloader_exec (file (mounton)))\n",
        "(allow init system_lib_file (file (mounton)))\n",
    )
    try:
        with open(cil_path) as f:
            cil_text = f.read()
        missing = [r for r in cil_rules if r.strip() not in cil_text]
        if missing:
            if cil_text and not cil_text.endswith("\n"):
                cil_text += "\n"
            with open(cil_path, "w") as f:
                f.write(cil_text + "".join(missing))
    except OSError as e:
        ctx.log(f"tethering mounton policy: cannot update {cil_path} ({e})")

    fc_path = os.path.join(system, "etc/selinux/plat_file_contexts")
    fc_rule = "/system/bin/netbpfload_pkb110\tu:object_r:bpfloader_exec:s0\n"
    try:
        with open(fc_path) as f:
            fc_text = f.read()
        if "netbpfload_pkb110" not in fc_text:
            if fc_text and not fc_text.endswith("\n"):
                fc_text += "\n"
            with open(fc_path, "w") as f:
                f.write(fc_text + fc_rule)
    except OSError as e:
        ctx.log(f"netbpfload label: cannot update {fc_path} ({e})")

    rc_dir = os.path.join(system, "etc/init")
    os.makedirs(rc_dir, exist_ok=True)
    rc_path = os.path.join(rc_dir, "init.pkb110_x670.rc")
    with open(rc_path, "w") as f:
        f.write(_PKB110_X670_RC)
    os.chmod(rc_path, 0o644)
    ctx.log("Staged PKB110 4.19 BPF compat for Infinix-X670")
