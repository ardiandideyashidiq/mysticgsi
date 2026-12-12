import glob
import io
import os
import tempfile
import zipfile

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
