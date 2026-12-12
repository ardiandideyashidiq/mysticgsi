"""DEX and JAR Dalvik method inspection helpers."""

import struct
import zipfile

from ..porting.tethering import _dex_string, _read_uleb128
from .hexpatch import normalize_hex


def inspect_dex_methods(
    dex_bytes: bytes,
    class_desc: str,
    method_name: str | None = None,
    *,
    hex_pattern: str | None = None,
) -> list[dict[str, object]]:
    """Inspect Dalvik methods matching class_desc (and optional method_name)."""
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return []
    str_off = struct.unpack_from("<I", dex_bytes, 60)[0]
    type_off = struct.unpack_from("<I", dex_bytes, 68)[0]
    meth_off = struct.unpack_from("<I", dex_bytes, 92)[0]
    cls_cnt, cls_off = struct.unpack_from("<II", dex_bytes, 96)

    pat_bytes = bytes.fromhex(normalize_hex(hex_pattern)) if hex_pattern else None
    results: list[dict[str, object]] = []

    for i in range(cls_cnt):
        c_idx, _, _, _, _, _, data_off, _ = struct.unpack_from(
            "<8I", dex_bytes, cls_off + i * 32
        )
        t_str = struct.unpack_from("<I", dex_bytes, type_off + c_idx * 4)[0]
        cls_name = _dex_string(dex_bytes, str_off, t_str)
        if class_desc not in cls_name or data_off == 0:
            continue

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
            m_name = _dex_string(dex_bytes, str_off, name_idx)
            if method_name and method_name != m_name:
                continue
            if code_off == 0:
                continue
            insns_size = struct.unpack_from("<I", dex_bytes, code_off + 12)[0]
            body = dex_bytes[code_off + 16 : code_off + 16 + insns_size * 2]
            entry: dict[str, object] = {
                "class_desc": cls_name,
                "method": m_name,
                "code_off": code_off,
                "insns_units": insns_size,
                "insns_hex": body[:64].hex(),
            }
            if pat_bytes is not None:
                offs: list[int] = []
                start = 0
                while True:
                    idx = body.find(pat_bytes, start)
                    if idx < 0:
                        break
                    offs.append(idx)
                    start = idx + 1
                entry["pattern_offsets"] = offs
            results.append(entry)
    return results


def inspect_jar_methods(
    path: str,
    class_desc: str,
    method_name: str | None = None,
    *,
    hex_pattern: str | None = None,
) -> list[dict[str, object]]:
    """Inspect Dalvik methods inside a .jar/.apk or raw .dex file."""
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:4] == b"dex\n":
        items = inspect_dex_methods(
            raw, class_desc, method_name, hex_pattern=hex_pattern
        )
        for item in items:
            item["dex"] = path
        return items

    results: list[dict[str, object]] = []
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            if not (
                info.filename.startswith("classes")
                and info.filename.endswith(".dex")
            ):
                continue
            dex = zf.read(info.filename)
            for item in inspect_dex_methods(
                dex, class_desc, method_name, hex_pattern=hex_pattern
            ):
                item["dex"] = info.filename
                results.append(item)
    return results
