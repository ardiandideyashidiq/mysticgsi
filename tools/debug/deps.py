"""Resolve native and framework dependencies when importing target apps."""

from collections import deque
import os
import shutil
import struct
import xml.etree.ElementTree as ET
import zipfile

_ELF_MAGIC = b"\x7fELF"
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10

_AXML_HEADER_TYPE = 0x0003
_AXML_STRING_POOL_TYPE = 0x0001
_AXML_UTF8_FLAG = 1 << 8

_SKIP_PARTITIONS = ("system", "system_ext", "product", "vendor")
_CORE_SYSTEM_LIBS = frozenset(
    {
        "libc.so",
        "libm.so",
        "libdl.so",
        "liblog.so",
        "libz.so",
        "libandroid.so",
        "libc++.so",
        "libstdc++.so",
        "libjnigraphics.so",
        "libmediandk.so",
        "libcamera2ndk.so",
        "libnativewindow.so",
        "libOpenSLES.so",
        "libOpenMAXAL.so",
        "libEGL.so",
        "libGLESv2.so",
        "libGLESv3.so",
        "libvulkan.so",
        "libneuralnetworks.so",
        "libicu.so",
        "libandroidicu.so",
    }
)
_KNOWN_CONFLICT_PERMS = (
    "androidx.legacy.v4.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
)
_LIB_SUBDIRS = {
    "arm64": (
        "system/system/lib64",
        "system/lib64",
        "system_ext/lib64",
        "product/lib64",
        "vendor/lib64",
    ),
    "arm": (
        "system/system/lib",
        "system/lib",
        "system_ext/lib",
        "product/lib",
        "vendor/lib",
    ),
}
_PERM_SUBDIRS = (
    "system/system/etc/permissions",
    "system/etc/permissions",
    "system_ext/etc/permissions",
    "product/etc/permissions",
    "vendor/etc/permissions",
)
_FW_SUBDIRS = (
    "system/system/framework",
    "system/framework",
    "system_ext/framework",
    "product/framework",
    "vendor/framework",
)


def _vaddr_to_offset(
    loads: list[tuple[int, int, int]], vaddr: int
) -> int | None:
    for p_vaddr, p_memsz, p_offset in loads:
        if p_vaddr <= vaddr < p_vaddr + p_memsz:
            return p_offset + (vaddr - p_vaddr)
    return None


def parse_elf_needed(data: bytes) -> tuple[str | None, list[str]]:
    """Return (arch, dt_needed_names) for an ELF32/ELF64 binary."""
    if len(data) < 52 or data[:4] != _ELF_MAGIC or data[5] != 1:
        return None, []
    ei_class = data[4]
    e_machine = struct.unpack_from("<H", data, 18)[0]
    arch = "arm64" if e_machine == 183 else "arm" if e_machine == 40 else None
    if arch is None:
        return None, []

    if ei_class == 2:
        if len(data) < 64:
            return arch, []
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        ph_fmt, ph_min = "<IIQQQQQQ", 56
        dyn_fmt, dyn_sz = "<qQ", 16
    elif ei_class == 1:
        e_phoff = struct.unpack_from("<I", data, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
        ph_fmt, ph_min = "<IIIIIIII", 32
        dyn_fmt, dyn_sz = "<iI", 8
    else:
        return arch, []

    if e_phentsize < ph_min or e_phoff + e_phentsize * e_phnum > len(data):
        return arch, []

    loads: list[tuple[int, int, int]] = []
    dyn_off = dyn_sz_bytes = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        fields = struct.unpack_from(ph_fmt, data, off)
        p_type = fields[0]
        if ei_class == 2:
            p_offset, p_vaddr, p_filesz, p_memsz = (
                fields[2],
                fields[3],
                fields[5],
                fields[6],
            )
        else:
            p_offset, p_vaddr, p_filesz, p_memsz = (
                fields[1],
                fields[2],
                fields[4],
                fields[5],
            )
        if p_type == _PT_LOAD:
            loads.append((p_vaddr, p_memsz, p_offset))
        elif p_type == _PT_DYNAMIC:
            dyn_off, dyn_sz_bytes = p_offset, p_filesz

    if not dyn_off or dyn_off + dyn_sz_bytes > len(data):
        return arch, []

    strtab_vaddr: int | None = None
    strsz = 0
    needed_offs: list[int] = []
    for pos in range(dyn_off, dyn_off + dyn_sz_bytes - dyn_sz + 1, dyn_sz):
        d_tag, d_val = struct.unpack_from(dyn_fmt, data, pos)
        if d_tag == _DT_NULL:
            break
        if d_tag == _DT_NEEDED:
            needed_offs.append(d_val)
        elif d_tag == _DT_STRTAB:
            strtab_vaddr = d_val
        elif d_tag == _DT_STRSZ:
            strsz = d_val

    if strtab_vaddr is None or not needed_offs:
        return arch, []
    strtab_off = _vaddr_to_offset(loads, strtab_vaddr)
    if strtab_off is None or strtab_off >= len(data):
        return arch, []
    end = min(len(data), strtab_off + strsz) if strsz else len(data)
    strtab = data[strtab_off:end]

    names: list[str] = []
    for off in needed_offs:
        if off < len(strtab):
            nul = strtab.find(0, off)
            raw = strtab[off:] if nul < 0 else strtab[off:nul]
            names.append(raw.decode("utf-8", "replace"))
    return arch, names


def _read_axml_len(buf: bytes, pos: int, utf8: bool) -> tuple[int, int]:
    if utf8:
        b0 = buf[pos]
        if b0 & 0x80:
            return ((b0 & 0x7F) << 8) | buf[pos + 1], pos + 2
        return b0, pos + 1
    u0 = struct.unpack_from("<H", buf, pos)[0]
    if u0 & 0x8000:
        u1 = struct.unpack_from("<H", buf, pos + 2)[0]
        return ((u0 & 0x7FFF) << 16) | u1, pos + 4
    return u0, pos + 2


def extract_axml_strings(data: bytes) -> list[str]:
    """Extract the string pool from a binary AndroidManifest.xml."""
    if len(data) < 16:
        return []
    rtype, r_hdr, _ = struct.unpack_from("<HHI", data, 0)
    if rtype != _AXML_HEADER_TYPE or r_hdr + 28 > len(data):
        return []
    stype, s_hdr, s_size = struct.unpack_from("<HHI", data, r_hdr)
    if stype != _AXML_STRING_POOL_TYPE or r_hdr + s_size > len(data):
        return []

    str_cnt, _, flags, strs_start, _ = struct.unpack_from(
        "<5I", data, r_hdr + 8
    )
    utf8 = bool(flags & _AXML_UTF8_FLAG)
    offs_base = r_hdr + s_hdr
    pool_base = r_hdr + strs_start
    if offs_base + str_cnt * 4 > len(data) or pool_base > len(data):
        return []

    out: list[str] = []
    for i in range(str_cnt):
        rel = struct.unpack_from("<I", data, offs_base + i * 4)[0]
        pos = pool_base + rel
        if pos >= len(data):
            continue
        if utf8:
            _, pos = _read_axml_len(data, pos, True)
            blen, pos = _read_axml_len(data, pos, True)
            out.append(data[pos : pos + blen].decode("utf-8", "replace"))
        else:
            clen, pos = _read_axml_len(data, pos, False)
            out.append(
                data[pos : pos + clen * 2].decode("utf-16le", "replace")
            )
    return out


def infer_source_root(target: str) -> str | None:
    """Walk up from target to find the firmware root containing partitions."""
    cur = os.path.abspath(target)
    if os.path.isfile(cur):
        cur = os.path.dirname(cur)
    for _ in range(8):
        if any(
            os.path.isdir(os.path.join(cur, p)) for p in _SKIP_PARTITIONS
        ):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None


def _index_libs(root: str) -> dict[str, dict[str, str]]:
    """Map arch -> {soname: full_path} under root."""
    out: dict[str, dict[str, str]] = {"arm64": {}, "arm": {}}
    for arch, subdirs in _LIB_SUBDIRS.items():
        for sub in subdirs:
            d = os.path.join(root, sub)
            if not os.path.isdir(d):
                continue
            for fn in os.listdir(d):
                if fn.endswith(".so") and fn not in out[arch]:
                    out[arch][fn] = os.path.join(d, fn)
    return out


def _index_permissions(
    root: str,
) -> tuple[dict[str, tuple[str, str]], list[tuple[str, str]]]:
    """Return (library_name -> (jar_file, xml_path), [(xml_path, text)])."""
    libs: dict[str, tuple[str, str]] = {}
    xmls: list[tuple[str, str]] = []
    for sub in _PERM_SUBDIRS:
        d = os.path.join(root, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".xml"):
                continue
            p = os.path.join(d, fn)
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            xmls.append((p, text))
            try:
                tree = ET.fromstring(text)
            except ET.ParseError:
                continue
            for elem in tree.iter("library"):
                name = elem.attrib.get("name")
                file_path = elem.attrib.get("file")
                if name and file_path and name not in libs:
                    libs[name] = (file_path, p)
    return libs, xmls


def _find_framework_jar(root: str, jar_ref: str) -> str | None:
    rel = jar_ref.lstrip("/")
    candidates = [os.path.join(root, rel)]
    if rel.startswith("system/"):
        candidates.append(os.path.join(root, "system", rel))
    base = os.path.basename(rel)
    for sub in _FW_SUBDIRS:
        candidates.append(os.path.join(root, sub, base))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def _rel_under(path: str, root: str) -> str:
    rel = os.path.relpath(path, root)
    if rel.startswith("system/system/"):
        return rel
    if rel.startswith("system/"):
        return os.path.join("system", rel)
    return os.path.join("system", rel)


def _scan_dex_loaded_libs(
    apk_path: str, src_libs: dict[str, dict[str, str]]
) -> list[tuple[str, str, str]]:
    """Find source .so libraries referenced by name in APK classes*.dex."""
    candidates: dict[str, tuple[str, str]] = {}
    for arch in ("arm64", "arm"):
        for so, path in src_libs[arch].items():
            if so in _CORE_SYSTEM_LIBS or not so.startswith("lib"):
                continue
            stem = so[3:-3]
            if len(stem) < 4:
                continue
            # Prefer non-core partitions (system_ext/product/vendor) for DEX
            # loadLibrary matches to avoid false positives on generic system libs.
            if (
                "/system_ext/" in path
                or "/product/" in path
                or "/vendor/" in path
            ):
                candidates.setdefault(stem, (arch, so))

    if not candidates:
        return []
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            if not (name.startswith("classes") and name.endswith(".dex")):
                continue
            dex_bytes = zf.read(name)
            for stem, (arch, so) in candidates.items():
                key = (arch, so)
                if key in seen:
                    continue
                if stem.encode("utf-8") in dex_bytes:
                    seen.add(key)
                    found.append((arch, so, src_libs[arch][so]))
    return found


def resolve_deps(
    target: str,
    source_root: str | None = None,
    gsi_root: str | None = None,
    copy_to: str | None = None,
    include_core: bool = False,
) -> dict:
    """Resolve native DT_NEEDED, DEX loadLibrary, JARs, and privapp XMLs."""
    abs_target = os.path.abspath(target)
    src_root = os.path.abspath(source_root) if source_root else (
        infer_source_root(abs_target) or os.path.dirname(abs_target)
    )
    src_libs = _index_libs(src_root)
    gsi_libs = (
        _index_libs(os.path.abspath(gsi_root))
        if gsi_root
        else {"arm64": {}, "arm": {}}
    )

    apk_paths: list[str] = []
    seed_elfs: list[tuple[str, str, bytes]] = []
    if os.path.isdir(abs_target):
        for r, dirs, files in os.walk(abs_target):
            dirs[:] = [d for d in dirs if d != "oat"]
            for fn in sorted(files):
                fp = os.path.join(r, fn)
                if fn.endswith(".apk"):
                    apk_paths.append(fp)
                elif fn.endswith(".so"):
                    with open(fp, "rb") as f:
                        seed_elfs.append((fp, "", f.read()))
    elif abs_target.endswith(".apk"):
        apk_paths.append(abs_target)
        parent = os.path.dirname(abs_target)
        lib_dir = os.path.join(parent, "lib")
        if os.path.isdir(lib_dir):
            for r, _, files in os.walk(lib_dir):
                for fn in sorted(files):
                    if fn.endswith(".so"):
                        fp = os.path.join(r, fn)
                        with open(fp, "rb") as f:
                            seed_elfs.append((fp, "", f.read()))
    else:
        with open(abs_target, "rb") as f:
            seed_elfs.append((abs_target, "", f.read()))

    manifest_strings: list[str] = []
    for apk in apk_paths:
        with zipfile.ZipFile(apk, "r") as zf:
            for name in zf.namelist():
                if name == "AndroidManifest.xml":
                    manifest_strings.extend(
                        extract_axml_strings(zf.read(name))
                    )
                elif name.startswith("lib/") and name.endswith(".so"):
                    seed_elfs.append((f"{apk}!{name}", name, zf.read(name)))

    bundled_sonames = {
        os.path.basename(n) for _, n, _ in seed_elfs if n
    } | {
        os.path.basename(p) for p, n, _ in seed_elfs if not n and p.endswith(".so")
    }

    queue: deque[tuple[str, str]] = deque()
    seen: set[tuple[str, str]] = set()
    for _, _, raw in seed_elfs:
        arch, needed = parse_elf_needed(raw)
        if not arch:
            continue
        for so in needed:
            key = (arch, so)
            if key not in seen:
                seen.add(key)
                queue.append(key)

    dex_seeded: list[str] = []
    for apk in apk_paths:
        for arch, so, _ in _scan_dex_loaded_libs(apk, src_libs):
            key = (arch, so)
            if key not in seen:
                seen.add(key)
                queue.append(key)
                dex_seeded.append(so)

    needed_from_source: list[dict[str, str]] = []
    satisfied_by_gsi: list[str] = []
    missing_everywhere: list[dict[str, str]] = []

    while queue:
        arch, so = queue.popleft()
        if so in bundled_sonames:
            continue
        if not include_core and so in _CORE_SYSTEM_LIBS:
            continue
        if so in gsi_libs[arch]:
            satisfied_by_gsi.append(f"{arch}:{so}")
            continue
        src_path = src_libs[arch].get(so)
        if not src_path:
            missing_everywhere.append({"arch": arch, "soname": so})
            continue
        needed_from_source.append(
            {
                "arch": arch,
                "soname": so,
                "source": src_path,
                "dest_rel": _rel_under(src_path, src_root),
            }
        )
        try:
            with open(src_path, "rb") as f:
                sub_arch, sub_needed = parse_elf_needed(f.read())
        except OSError:
            continue
        for dep in sub_needed:
            key = (sub_arch or arch, dep)
            if key not in seen:
                seen.add(key)
                queue.append(key)

    src_perm_libs, src_xmls = _index_permissions(src_root)
    gsi_perm_libs, _ = (
        _index_permissions(os.path.abspath(gsi_root))
        if gsi_root
        else ({}, [])
    )

    framework_jars: list[dict[str, str]] = []
    perm_xmls: list[dict[str, str]] = []
    seen_files: set[str] = set()
    m_set = set(manifest_strings)

    for lib_name, (jar_ref, xml_path) in src_perm_libs.items():
        if lib_name not in m_set or lib_name in gsi_perm_libs:
            continue
        jar_src = _find_framework_jar(src_root, jar_ref)
        if jar_src and jar_src not in seen_files:
            seen_files.add(jar_src)
            framework_jars.append(
                {
                    "library": lib_name,
                    "source": jar_src,
                    "dest_rel": _rel_under(jar_src, src_root),
                }
            )
        if xml_path not in seen_files:
            seen_files.add(xml_path)
            perm_xmls.append(
                {
                    "reason": f"uses-library:{lib_name}",
                    "source": xml_path,
                    "dest_rel": _rel_under(xml_path, src_root),
                }
            )

    if "priv-app" in abs_target.split(os.sep):
        app_hint = os.path.basename(
            abs_target if os.path.isdir(abs_target) else os.path.dirname(abs_target)
        )
        pkg_candidates = [
            s for s in manifest_strings[:30]
            if "." in s and " " not in s and not s.startswith("android.")
        ]
        for xml_path, text in src_xmls:
            if xml_path in seen_files:
                continue
            if (
                app_hint in text
                or any(pkg in text for pkg in pkg_candidates[:5])
            ):
                seen_files.add(xml_path)
                perm_xmls.append(
                    {
                        "reason": "privapp-permissions",
                        "source": xml_path,
                        "dest_rel": _rel_under(xml_path, src_root),
                    }
                )

    copied: list[str] = []
    if copy_to:
        dst_root = os.path.abspath(copy_to)
        app_src_dir = (
            abs_target
            if os.path.isdir(abs_target)
            else os.path.dirname(abs_target)
        )
        if apk_paths:
            rel_dir = _rel_under(app_src_dir, src_root)
            dst_dir = os.path.join(dst_root, rel_dir)
            for r, dirs, files in os.walk(app_src_dir):
                dirs[:] = [d for d in dirs if d != "oat"]
                sub_rel = os.path.relpath(r, app_src_dir)
                out_r = dst_dir if sub_rel == "." else os.path.join(dst_dir, sub_rel)
                os.makedirs(out_r, exist_ok=True)
                for fn in files:
                    sp = os.path.join(r, fn)
                    dp = os.path.join(out_r, fn)
                    shutil.copy2(sp, dp)
                    copied.append(dp)
        else:
            dp = os.path.join(dst_root, _rel_under(abs_target, src_root))
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            shutil.copy2(abs_target, dp)
            copied.append(dp)

        for item in needed_from_source + framework_jars + perm_xmls:
            dp = os.path.join(dst_root, item["dest_rel"])
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            shutil.copy2(item["source"], dp)
            copied.append(dp)

    conflict_perms = [p for p in _KNOWN_CONFLICT_PERMS if p in m_set]

    return {
        "target": abs_target,
        "source_root": src_root,
        "gsi_root": os.path.abspath(gsi_root) if gsi_root else None,
        "dex_seeded": sorted(dex_seeded),
        "conflict_permissions": conflict_perms,
        "needed_from_source": needed_from_source,
        "framework_jars": framework_jars,
        "permission_xmls": perm_xmls,
        "satisfied_by_gsi_count": len(satisfied_by_gsi),
        "missing_everywhere": missing_everywhere,
        "copied": copied,
    }
