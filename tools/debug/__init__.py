"""Debugging, reverse engineering, and hex-patch verification helpers."""

from .adb_triage import collect_device_status, format_device_status
from .deps import parse_elf_needed, resolve_deps
from .dex_inspect import inspect_dex_methods, inspect_jar_methods
from .disasm import (
    disassemble_around,
    disassemble_bytes_capstone,
    find_aarch64_string_xrefs,
    find_objdump,
    find_strings,
    inspect_elf,
)
from .extract import (
    extract_from_apex,
    extract_from_image,
    extract_from_tree,
    extract_target,
    list_apex_contents,
)
from .hexpatch import (
    check_aarch64_hex,
    decode_aarch64_insn,
    find_pattern_matches,
    find_unique_contexts,
    normalize_hex,
    suggest_unique_context,
    swap_endian_32,
    verify_patch_pairs,
)
from .live_mount import bind_mount_target, unmount_target
from .logcat import format_logcat_summary, pull_logcat, summarize_logcat
from .pstore import (
    analyze_console_ramoops,
    analyze_pmsg_ramoops,
    analyze_pstore_dir,
    format_pstore_report,
    pull_pstore,
)
from .sepolicy import (
    check_cil_against_neverallows,
    parse_avc_denials,
    pull_avc_denials,
)

__all__ = [
    "analyze_console_ramoops",
    "analyze_pmsg_ramoops",
    "analyze_pstore_dir",
    "bind_mount_target",
    "check_aarch64_hex",
    "check_cil_against_neverallows",
    "collect_device_status",
    "decode_aarch64_insn",
    "disassemble_around",
    "disassemble_bytes_capstone",
    "extract_from_apex",
    "extract_from_image",
    "extract_from_tree",
    "extract_target",
    "find_aarch64_string_xrefs",
    "find_objdump",
    "find_pattern_matches",
    "find_strings",
    "find_unique_contexts",
    "format_device_status",
    "format_logcat_summary",
    "format_pstore_report",
    "inspect_dex_methods",
    "inspect_elf",
    "inspect_jar_methods",
    "list_apex_contents",
    "normalize_hex",
    "parse_avc_denials",
    "parse_elf_needed",
    "pull_avc_denials",
    "pull_logcat",
    "pull_pstore",
    "resolve_deps",
    "suggest_unique_context",
    "summarize_logcat",
    "swap_endian_32",
    "unmount_target",
    "verify_patch_pairs",
]
