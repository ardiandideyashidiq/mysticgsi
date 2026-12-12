"""Debugging, reverse engineering, and hex-patch verification helpers."""

from .adb_triage import collect_device_status, format_device_status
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
from .logcat import format_logcat_summary, pull_logcat, summarize_logcat
from .pstore import (
    analyze_console_ramoops,
    analyze_pmsg_ramoops,
    analyze_pstore_dir,
    format_pstore_report,
    pull_pstore,
)

__all__ = [
    "analyze_console_ramoops",
    "analyze_pmsg_ramoops",
    "analyze_pstore_dir",
    "check_aarch64_hex",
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
    "inspect_elf",
    "list_apex_contents",
    "normalize_hex",
    "pull_logcat",
    "pull_pstore",
    "suggest_unique_context",
    "summarize_logcat",
    "swap_endian_32",
    "verify_patch_pairs",
]
