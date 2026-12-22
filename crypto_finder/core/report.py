"""Reports: Markdown and plain text for people, a versioned JSON document for scripts.

Names that come from the binary (function names) pass through :func:`plain`
or :func:`md_escape` before they reach a report or a comment: control
characters become spaces, Markdown table syntax is escaped and every name is
cut to 200 characters.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .families import Level, by_id, display_names
from .inventory import AlgorithmRecord, FunctionRecord, Inventory, TableRecord, describe_layout

__all__ = (
    "COMMENT_PREFIX",
    "REPORT_FORMAT",
    "REPORT_VERSION",
    "hexs",
    "markdown_report",
    "md_escape",
    "merge_comment",
    "plain",
    "plaintext_report",
    "report_json",
    "strip_comment",
)

COMMENT_PREFIX = "[crypto-finder]"
REPORT_FORMAT = "crypto-finder-report"
REPORT_VERSION = 1
MAX_NAME = 200
#: Characters with a meaning in Markdown (or HTML) and what stands for them in a report.
_MD_SPECIAL = (("\\", "\\\\"), ("|", "\\|"), ("`", "'"), ("*", "\\*"), ("_", "\\_"), ("[", "\\["), ("]", "\\]"),
               ("<", "&lt;"), (">", "&gt;"), ("#", "\\#"), ("&", "&amp;"))


def plain(text: object, limit: int = MAX_NAME) -> str:
    """One printable line of at most ``limit`` characters."""
    value = str(text)
    if len(value) > 4 * limit:
        value = value[:4 * limit]
    cleaned = "".join(" " if ord(ch) < 32 or 0x7F <= ord(ch) < 0xA0 or ch in "\u2028\u2029" else ch for ch in value)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        cleaned = cleaned[:limit - 3] + "..."
    return cleaned


def md_escape(text: object, limit: int = MAX_NAME) -> str:
    """:func:`plain` text that is safe inside a Markdown table cell or paragraph."""
    table = dict(_MD_SPECIAL)
    return "".join(table.get(ch, ch) for ch in plain(text, limit))


def hexs(value: Optional[int]) -> Optional[str]:
    return None if value is None else f"{value:#x}"


def strip_comment(existing: Optional[str]) -> str:
    """``existing`` without its ``[crypto-finder]`` lines."""
    if not existing:
        return ""
    kept = [line for line in str(existing).split("\n") if not line.startswith(COMMENT_PREFIX)]
    return "\n".join(kept).strip("\n")


def merge_comment(existing: Optional[str], lines: Sequence[str]) -> str:
    """Replace the ``[crypto-finder]`` lines of ``existing`` with ``lines`` (one line each); keep the rest."""
    kept = strip_comment(existing)
    new = [f"{COMMENT_PREFIX} {plain(line, 400)}" for line in lines]
    return "\n".join(([kept] if kept else []) + new)


# --------------------------------------------------------------------------- shared pieces


def _where(record: TableRecord) -> str:
    return f"{record.address:#x}" if record.mapped else f"file+{(record.file_offset or 0):#x}"


def _level_note(min_level: Level) -> str:
    return f"evidence at {min_level.label} confidence or above is annotated"


def _more(count: int, shown: int) -> str:
    """``", ... (N in all)"`` when only ``shown`` of ``count`` items are listed."""
    return f", ... ({count} in all)" if count > shown else ""


def _claim_text(record: FunctionRecord, minimum: Level, maximum: Optional[Level] = None) -> List[str]:
    out = []
    for claim in record.claims:
        if claim.level < minimum or (maximum is not None and claim.level > maximum):
            continue
        bits = []
        if claim.constants:
            bits.append(f"{len(claim.constants)} constants ({', '.join(claim.constants[:3])}"
                        f"{', ...' if len(claim.constants) > 3 else ''})")
        if claim.fingerprints:
            bits.append("rotations/shifts " + ", ".join(f"{op} {amount}" for op, amount, _w in claim.fingerprints[:6])
                        + _more(len(claim.fingerprints), 6))
        if claim.tables:
            bits.append("uses " + ", ".join(claim.tables[:4]) + _more(len(claim.tables), 4))
        out.append(f"{claim.label} ({claim.level.label}): " + "; ".join(bits))
    return out


def _sections(inventory: Inventory, min_level: Level) -> Dict[str, list]:
    pqc = [t for t in inventory.tables if t.level >= min_level and set(t.families) <= {"mlkem", "mldsa"}]
    in_pqc = {id(t) for t in pqc}
    return {
        "algorithms": [a for a in inventory.algorithms if a.level >= min_level],
        "tables": [t for t in inventory.tables if t.level >= min_level and t.mapped and id(t) not in in_pqc],
        "unmapped": [t for t in inventory.tables if t.level >= min_level and not t.mapped and id(t) not in in_pqc],
        "pqc": pqc,
        "functions": [f for f in inventory.functions if f.level >= min_level],
        "low_algorithms": [a for a in inventory.algorithms if a.level < min_level],
        "low_functions": [f for f in inventory.functions if any(c.level < min_level for c in f.claims)],
    }


# --------------------------------------------------------------------------- Markdown


def _md_algorithm(a: AlgorithmRecord) -> str:
    param = f" ({md_escape(a.parameter)})" if a.parameter else ""
    return (f"| {md_escape(a.name)}{param} | {a.kind} | {a.level.label} | {a.tables} | {a.pqc} | {a.functions} | "
            f"{'yes' if a.quantum_vulnerable else 'no'} |")


def _md_table(t: TableRecord) -> str:
    return (f"| {_where(t)} | {md_escape(t.name)} | {md_escape(display_names(t.families))} | "
            f"{describe_layout(t.layout, t.type_width, t.order)} | {md_escape(t.detail)} | {t.level.label} |")


def markdown_report(inventory: Inventory, title: str, file_name: str, min_level: Level = Level.MEDIUM,
                    applied: Sequence[Tuple[str, str]] = ()) -> str:
    s = _sections(inventory, min_level)
    lines = [f"# {md_escape(title)}", ""]
    lines.append(f"File: {md_escape(file_name)}. {len(s['algorithms'])} algorithms, "
                 f"{len(s['tables']) + len(s['unmapped']) + len(s['pqc'])} tables and {len(s['functions'])} "
                 f"functions at {min_level.label} confidence or above ({_level_note(min_level)}).")
    lines.append("")
    if inventory.empty:
        lines += ["No cryptographic constants or tables were found.", ""]
    if s["algorithms"]:
        lines += ["## Algorithms", "", "| Algorithm | Kind | Confidence | Tables | ML-KEM/ML-DSA tables | Functions | "
                  "Quantum-vulnerable |", "|---|---|---|---|---|---|---|"]
        lines += [_md_algorithm(a) for a in s["algorithms"]]
        lines.append("")
    header = ["| Location | Name | Algorithm | Stored as | Found | Confidence |", "|---|---|---|---|---|---|"]
    if s["tables"]:
        lines += ["## Tables", ""] + header + [_md_table(t) for t in s["tables"]] + [""]
    if s["pqc"]:
        lines += ["## ML-KEM and ML-DSA tables", ""] + header + [_md_table(t) for t in s["pqc"]] + [""]
    if s["unmapped"]:
        lines += ["## Tables outside the mapped segments", "",
                  "These bytes are in the file but in no segment (headers, unloaded sections, overlays); open the "
                  "Raw view to annotate them.", ""] + header + [_md_table(t) for t in s["unmapped"]] + [""]
    if s["functions"]:
        lines += ["## Functions", "", "| Address | Function | Evidence |", "|---|---|---|"]
        for f in s["functions"]:
            evidence = "<br>".join(md_escape(t, 400) for t in _claim_text(f, min_level))
            lines.append(f"| {f.start:#x} | {md_escape(f.name)} | {evidence} |")
        lines.append("")
    if s["low_algorithms"] or s["low_functions"]:
        lines += ["## Low confidence (not annotated)", "",
                  "Single shared constants, such as the TEA delta that golden-ratio hashing also uses, stay here "
                  "until other evidence confirms them.", ""]
        for a in s["low_algorithms"]:
            lines.append(f"- {md_escape(a.name)}: {a.tables} tables, {a.functions} functions")
        for f in s["low_functions"][:200]:
            for text in _claim_text(f, Level.LOW, Level(min_level - 1)):
                lines.append(f"- {f.start:#x} {md_escape(f.name)}: {md_escape(text, 400)}")
        if len(s["low_functions"]) > 200:
            lines.append(f"- and {len(s['low_functions']) - 200} more functions (see the JSON report)")
        lines.append("")
    if applied:
        lines += ["## Changes", "", "| Change | Count |", "|---|---|"]
        lines += [f"| {md_escape(name)} | {md_escape(value)} |" for name, value in applied]
        lines.append("")
    notes = [f"{md_escape(reason)}: {count}" for reason, count in sorted(inventory.skipped.items()) if count]
    notes += [f"{md_escape(limit.detail, 400)}" for limit in inventory.limits]
    if notes:
        lines += ["## Skipped and limits", ""] + [f"- {n}" for n in notes] + [""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- plain text


def plaintext_report(inventory: Inventory, title: str, file_name: str, min_level: Level = Level.MEDIUM,
                     applied: Sequence[Tuple[str, str]] = ()) -> str:
    s = _sections(inventory, min_level)
    lines = [plain(title), "", f"File: {plain(file_name)} ({_level_note(min_level)})", ""]
    if inventory.empty:
        lines += ["No cryptographic constants or tables were found.", ""]
    if s["algorithms"]:
        lines.append("Algorithms:")
        for a in s["algorithms"]:
            param = f" ({plain(a.parameter)})" if a.parameter else ""
            lines.append(f"  {plain(a.name)}{param}: {a.level.label}, {a.tables} tables, {a.pqc} ML-KEM/ML-DSA "
                         f"tables, {a.functions} functions{', quantum-vulnerable' if a.quantum_vulnerable else ''}")
        lines.append("")
    for key, heading in (("tables", "Tables:"), ("pqc", "ML-KEM and ML-DSA tables:"),
                         ("unmapped", "Tables outside the mapped segments:")):
        if s[key]:
            lines.append(heading)
            for t in s[key]:
                lines.append(f"  {_where(t)} {plain(t.name)} ({plain(display_names(t.families))}, "
                             f"{describe_layout(t.layout, t.type_width, t.order)}, {plain(t.detail)}, {t.level.label})")
            lines.append("")
    if s["functions"]:
        lines.append("Functions:")
        for f in s["functions"]:
            lines.append(f"  {f.start:#x} {plain(f.name)}: " + "; ".join(plain(t, 400) for t in _claim_text(f, min_level)))
        lines.append("")
    if s["low_algorithms"]:
        lines.append("Low confidence (not annotated): " + ", ".join(plain(a.name) for a in s["low_algorithms"]))
        lines.append("")
    if applied:
        lines.append("Changes:")
        lines += [f"  {plain(name)}: {plain(value)}" for name, value in applied]
        lines.append("")
    for reason, count in sorted(inventory.skipped.items()):
        if count:
            lines.append(f"Skipped: {plain(reason)}: {count}")
    for limit in inventory.limits:
        lines.append(f"Limit: {plain(limit.detail, 400)}")
    return "\n".join(lines).rstrip("\n") + "\n"


# --------------------------------------------------------------------------- JSON


def _table_json(t: TableRecord) -> Dict[str, Any]:
    return {
        "address": hexs(t.address) if t.mapped else None,
        "file_offset": hexs(t.file_offset),
        "region": t.region_kind,
        "name": t.name,
        "families": list(t.families),
        "layout": t.layout,
        "element_size": t.type_width,
        "byte_order": t.order,
        "count": t.count,
        "signed": t.signed,
        "matched_bytes": t.matched_bytes,
        "total_bytes": t.total_bytes,
        "complete": t.complete,
        "confidence": t.level.label,
        "source": t.source,
        "detail": t.detail,
    }


def _function_json(f: FunctionRecord) -> Dict[str, Any]:
    return {
        "start": hexs(f.start),
        "name": plain(f.name),
        "confidence": f.level.label,
        "claims": [{
            "families": list(c.families),
            "name": c.label,
            "confidence": c.level.label,
            "constants": list(c.constants),
            "fingerprints": [[op, amount, width] for op, amount, width in c.fingerprints],
            "tables": list(c.tables),
            "labels": [[hexs(m.value), m.width, m.label] for m in c.matches],
        } for c in f.claims],
    }


def _algorithm_json(a: AlgorithmRecord) -> Dict[str, Any]:
    families = by_id()
    primitive = {families[f].cbom_primitive for f in a.families if f in families}
    return {
        "id": a.key,
        "families": list(a.families),
        "name": a.name,
        "kind": a.kind,
        "primitive": primitive.pop() if len(primitive) == 1 else None,
        "confidence": a.level.label,
        "parameter": a.parameter,
        "quantum_vulnerable": a.quantum_vulnerable,
        "tables": a.tables,
        "pqc_tables": a.pqc,
        "functions": a.functions,
        "locations": [{"kind": kind, "location": hexs(location), "context": plain(context)}
                      for kind, location, context in a.locations],
        "locations_total": max(a.locations_total, len(a.locations)),
        "locations_truncated": a.locations_dropped > 0,
    }


def report_json(inventory: Inventory, file_info: Mapping[str, Any], settings: Mapping[str, Any]) -> Dict[str, Any]:
    """The versioned JSON report (addresses as ``"0x..."`` strings; deterministic order)."""
    info = {}
    for key in sorted(file_info):
        value = file_info[key]
        info[key] = hexs(value) if key == "image_base" and isinstance(value, int) else value
    return {
        "format": REPORT_FORMAT,
        "version": REPORT_VERSION,
        "file": info,
        "settings": {key: settings[key] for key in sorted(settings)},
        "algorithms": [_algorithm_json(a) for a in inventory.algorithms],
        "tables": [_table_json(t) for t in inventory.tables],
        "functions": [_function_json(f) for f in inventory.functions],
        "skipped": {key: inventory.skipped[key] for key in sorted(inventory.skipped)},
        "limits": [{"name": limit.name, "detail": limit.detail} for limit in inventory.limits],
        "stats": {key: inventory.stats[key] for key in sorted(inventory.stats)},
    }
