"""SELinux AVC denial parsing and CIL neverallow checking helpers."""

import re

from .adb_triage import Runner, default_runner, find_adb

_AVC_RE = re.compile(
    r"avc:\s+denied\s+\{\s*([^}]+)\s*\}.*?"
    r"scontext=u:r:([^:\s]+):s0\s+"
    r"tcontext=u:object_r:([^:\s]+):s0\s+"
    r"tclass=(\S+)"
)
_ALLOW_RE = re.compile(
    r"\(\s*allow\s+(\S+)\s+(\S+)\s+\(\s*(\S+)\s+\(([^)]+)\)\s*\)\s*\)"
)
_TYPEATTR_SET_RE = re.compile(
    r"\(\s*typeattributeset\s+(\S+)\s+\(([^()]+)\)\s*\)"
)
_BASE_NOT_RE = re.compile(
    r"\(\s*typeattributeset\s+(base_typeattr_\d+)\s+"
    r"\(\s*and\s+\(\s*(\S+)\s*\)\s+\(\s*not\s+\(([^()]+)\)\s*\)\s*\)\s*\)"
)
_NEVERALLOW_RE = re.compile(
    r"\(\s*neverallow\s+(\S+)\s+(\S+)\s+\(\s*(\S+)\s+\(([^)]+)\)\s*\)\s*\)"
)


def parse_avc_denials(text: str) -> list[dict[str, object]]:
    """Parse and deduplicate AVC denials into CIL allow suggestions."""
    grouped: dict[tuple[str, str, str], set[str]] = {}
    for line in text.splitlines():
        m = _AVC_RE.search(line)
        if not m:
            continue
        perms, src, tgt, tclass = m.groups()
        key = (src, tgt, tclass)
        grouped.setdefault(key, set()).update(perms.split())

    results: list[dict[str, object]] = []
    for (src, tgt, tclass), perms in sorted(grouped.items()):
        perm_list = sorted(perms)
        cil = f"(allow {src} {tgt} ({tclass} ({' '.join(perm_list)})))"
        results.append(
            {
                "source": src,
                "target": tgt,
                "tclass": tclass,
                "perms": perm_list,
                "cil": cil,
            }
        )
    return results


def pull_avc_denials(
    *,
    domain: str | None = None,
    serial: str | None = None,
    runner: Runner = default_runner,
) -> list[dict[str, object]]:
    """Pull logcat + dmesg from device and return parsed AVC denials."""
    adb = find_adb() or "adb"
    base = [adb, "-s", serial] if serial else [adb]
    cmd = "logcat -d -b all 2>/dev/null; dmesg 2>/dev/null"
    rc, out, err = runner([*base, "shell", f"su -c '{cmd}'"])
    if rc != 0:
        rc, out, err = runner([*base, "shell", cmd])
    if rc != 0 and not out:
        raise RuntimeError((err or "failed to pull logs").strip())
    denials = parse_avc_denials(out)
    if domain:
        denials = [d for d in denials if d["source"] == domain]
    return denials


def _expand_cil_attrs(cil_text: str) -> dict[str, set[str]]:
    attrs: dict[str, set[str]] = {}
    for attr, members in _TYPEATTR_SET_RE.findall(cil_text):
        attrs.setdefault(attr, set()).update(members.split())
    # Resolve simple `(and (base) (not (excluded...)))` base_typeattrs.
    exclusions: dict[str, tuple[str, set[str]]] = {}
    for base_name, pos_attr, neg_list in _BASE_NOT_RE.findall(cil_text):
        exclusions[base_name] = (pos_attr, set(neg_list.split()))
    for base_name, (pos_attr, neg) in exclusions.items():
        pos_members = attrs.get(pos_attr, {pos_attr})
        attrs[base_name] = pos_members - neg
    return attrs


def _matches_type(
    candidate: str, policy_sym: str, attrs: dict[str, set[str]]
) -> bool:
    if candidate == policy_sym:
        return True
    if policy_sym in attrs and candidate in attrs[policy_sym]:
        return True
    # Also check if candidate is an attribute containing policy_sym, or
    # shares a concrete type with policy_sym.
    cand_set = attrs.get(candidate, {candidate})
    pol_set = attrs.get(policy_sym, {policy_sym})
    return bool(cand_set & pol_set)


def check_cil_against_neverallows(
    cil_text: str, candidate_rules: list[str]
) -> list[dict[str, object]]:
    """Check candidate CIL allow rules against neverallow rules in cil_text."""
    attrs = _expand_cil_attrs(cil_text)
    neverallows = _NEVERALLOW_RE.findall(cil_text)
    conflicts: list[dict[str, object]] = []

    for rule in candidate_rules:
        m = _ALLOW_RE.search(rule.strip())
        if not m:
            conflicts.append(
                {"rule": rule.strip(), "error": "invalid CIL allow syntax"}
            )
            continue
        src, tgt, tclass, perms_str = m.groups()
        perms = set(perms_str.split())
        for na_src, na_tgt, na_cls, na_perms_str in neverallows:
            if na_cls != tclass:
                continue
            overlap = perms & set(na_perms_str.split())
            if not overlap:
                continue
            if _matches_type(src, na_src, attrs) and _matches_type(
                tgt, na_tgt, attrs
            ):
                conflicts.append(
                    {
                        "rule": rule.strip(),
                        "neverallow": (
                            f"(neverallow {na_src} {na_tgt}"
                            f" ({na_cls} ({na_perms_str.strip()})))"
                        ),
                        "perms": sorted(overlap),
                    }
                )
    return conflicts
