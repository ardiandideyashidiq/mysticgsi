"""Extract binaries and libraries from images, build trees, and APEXes."""

import io
import os
import shutil
import subprocess
import tempfile
import zipfile

from tools.fs import detect_filesystem, extract_erofs
from tools.fs.erofs import find_erofs_tool
from tools.fs.ext4 import Ext4Error, Ext4Filesystem
from tools.fs.ext4.filesystem import ROOT_INODE


def unpack_apex_payload(apex_path: str, out_img: str) -> bool:
    """Extract apex_payload.img from a regular or compressed APEX."""
    try:
        with zipfile.ZipFile(apex_path, "r") as zf:
            names = set(zf.namelist())
            if "apex_payload.img" in names:
                with zf.open("apex_payload.img") as src, open(
                    out_img, "wb"
                ) as dst:
                    shutil.copyfileobj(src, dst)
                return True
            if "original_apex" in names:
                raw = zf.read("original_apex")
                with zipfile.ZipFile(io.BytesIO(raw), "r") as inner:
                    if "apex_payload.img" not in inner.namelist():
                        return False
                    with inner.open("apex_payload.img") as src, open(
                        out_img, "wb"
                    ) as dst:
                        shutil.copyfileobj(src, dst)
                    return True
    except (OSError, zipfile.BadZipFile):
        return False
    return False


def _walk_ext4_files(fs: Ext4Filesystem) -> list[str]:
    files: list[str] = []
    root = fs.read_inode(ROOT_INODE)
    visited = {ROOT_INODE}
    pending = [(root, "")]
    while pending:
        directory, rel = pending.pop()
        for name, number in fs.iter_dir(directory):
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            if name in (".", ".."):
                continue
            child_rel = f"{rel}/{name}" if rel else name
            inode = fs.read_inode(number)
            if inode.is_dir:
                if number not in visited:
                    visited.add(number)
                    pending.append((inode, child_rel))
            else:
                files.append(child_rel)
    files.sort()
    return files


def _read_ext4_file(
    image_path: str, rel_path: str, out_path: str
) -> bool:
    clean = rel_path.lstrip("/")
    candidates = [clean]
    if not clean.startswith("system/"):
        candidates.append(f"system/{clean}")
    try:
        with Ext4Filesystem(image_path) as fs:
            for cand in candidates:
                inode = fs.lookup(cand)
                if inode and inode.is_file:
                    parent = os.path.dirname(os.path.abspath(out_path))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(out_path, "wb") as out_f:
                        fs.write_file(inode, out_f)
                    return True
    except (OSError, Ext4Error):
        return False
    return False


def _extract_erofs_file(
    image_path: str, rel_path: str, out_path: str
) -> bool:
    clean = rel_path.lstrip("/")
    tool = find_erofs_tool()
    fsck = shutil.which("fsck.erofs")
    if tool is None and fsck is None:
        return False
    candidates = [clean]
    if not clean.startswith("system/"):
        candidates.append(f"system/{clean}")

    with tempfile.TemporaryDirectory(prefix="erofs_one_") as tmp:
        fsck_bin = (
            tool[0] if tool and tool[1] == "fsck.erofs" else fsck
        )
        if fsck_bin:
            for idx, cand in enumerate(candidates):
                target_file = os.path.join(tmp, f"one_{idx}")
                rc = subprocess.run(
                    [
                        fsck_bin,
                        f"--path=/{cand}",
                        f"--extract={target_file}",
                        "--overwrite",
                        os.path.abspath(image_path),
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ).returncode
                if rc == 0 and os.path.isfile(target_file):
                    _copy_out(target_file, out_path)
                    return True
        full_dir = os.path.join(tmp, "full")
        stem = os.path.splitext(os.path.basename(image_path))[0]
        if extract_erofs(image_path, full_dir):
            for cand in candidates:
                for base in (os.path.join(full_dir, stem), full_dir):
                    src = os.path.join(base, cand)
                    if os.path.isfile(src):
                        _copy_out(src, out_path)
                        return True
    return False


def _copy_out(src: str, dst: str) -> None:
    parent = os.path.dirname(os.path.abspath(dst))
    if parent:
        os.makedirs(parent, exist_ok=True)
    shutil.copy2(src, dst)


def _extract_from_fs_image(
    image_path: str, rel_path: str, out_path: str
) -> bool:
    fs_type = detect_filesystem(image_path)
    if fs_type in ("ext2", "ext3", "ext4"):
        return _read_ext4_file(image_path, rel_path, out_path)
    if fs_type == "erofs":
        return _extract_erofs_file(image_path, rel_path, out_path)
    return False


def list_apex_contents(apex_path: str) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="apex_ls_") as tmp:
        payload = os.path.join(tmp, "apex_payload.img")
        if not unpack_apex_payload(apex_path, payload):
            return []
        fs_type = detect_filesystem(payload)
        if fs_type in ("ext2", "ext3", "ext4"):
            with Ext4Filesystem(payload) as fs:
                return _walk_ext4_files(fs)
        if fs_type == "erofs":
            out_dir = os.path.join(tmp, "erofs")
            if extract_erofs(payload, out_dir):
                walk_root = os.path.join(out_dir, "apex_payload")
                if not os.path.isdir(walk_root):
                    walk_root = out_dir
                found: list[str] = []
                for root, _, names in os.walk(walk_root):
                    for n in names:
                        rel = os.path.relpath(
                            os.path.join(root, n), walk_root
                        )
                        found.append(rel.replace(os.sep, "/"))
                found.sort()
                return found
    return []


def extract_from_apex(
    apex_path: str, inner_path: str, out_path: str
) -> bool:
    with tempfile.TemporaryDirectory(prefix="apex_ext_") as tmp:
        payload = os.path.join(tmp, "apex_payload.img")
        if not unpack_apex_payload(apex_path, payload):
            return False
        return _extract_from_fs_image(payload, inner_path, out_path)


def extract_from_image(
    image_path: str, target_path: str, out_path: str
) -> bool:
    if "::" in target_path:
        apex_rel, inner_rel = target_path.split("::", 1)
        with tempfile.TemporaryDirectory(prefix="img_apex_") as tmp:
            apex_local = os.path.join(tmp, os.path.basename(apex_rel))
            if not _extract_from_fs_image(image_path, apex_rel, apex_local):
                return False
            return extract_from_apex(apex_local, inner_rel, out_path)
    return _extract_from_fs_image(image_path, target_path, out_path)


def _resolve_in_tree(tree_dir: str, rel_path: str) -> str | None:
    clean = rel_path.lstrip("/")
    prefixes = ("", "system", "system/system", "system_ext", "product",
                "vendor")
    for pref in prefixes:
        cand = os.path.join(tree_dir, pref, clean) if pref else os.path.join(
            tree_dir, clean
        )
        if os.path.isfile(cand):
            return cand
    return None


def extract_from_tree(
    tree_dir: str, target_path: str, out_path: str
) -> bool:
    if "::" in target_path:
        apex_rel, inner_rel = target_path.split("::", 1)
        apex_path = _resolve_in_tree(tree_dir, apex_rel)
        if apex_path is None:
            return False
        return extract_from_apex(apex_path, inner_rel, out_path)
    src = _resolve_in_tree(tree_dir, target_path)
    if src is None:
        return False
    _copy_out(src, out_path)
    return True


def extract_target(source: str, target_path: str, out_path: str) -> bool:
    if os.path.isdir(source):
        return extract_from_tree(source, target_path, out_path)
    if source.endswith((".apex", ".capex")):
        return extract_from_apex(source, target_path, out_path)
    if os.path.isfile(source):
        return extract_from_image(source, target_path, out_path)
    return False
