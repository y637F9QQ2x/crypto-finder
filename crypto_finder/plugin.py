"""Plugin registration (commands, settings, the view event) and the commands.

Every command runs as a cancellable background task.  Scan and Annotate
always scans; the read-only commands (Show Report, the exports) reuse the
analysis of the session (``bv.session_data``) while the view's segments, its
analysis state, its function count and the settings that change what is
found are the same.  Only one task runs per view at a time, and a task is
created only once the view is free (creating one shows it in the status bar).
The constant renderer is registered by the adapter when labels are first
published.
"""

from __future__ import annotations

import dataclasses
import datetime
import functools
import json
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import binaryninja as bn

from . import __version__
from . import bn_adapter as adapter
from .core.bytesrc import Region, clip_regions
from .core.cbom import cbom
from .core.code import analyze_functions
from .core.errors import Limit, ScanCancelled
from .core.inventory import MAX_LOCATIONS, Inventory, annotation_plan, build_inventory
from .core.options import SETTINGS, Budget, ScanOptions, options_from_values
from .core.report import markdown_report, plaintext_report, report_json
from .core.scan import ScanTally, scan_region

__all__ = ["MENU", "SETTINGS", "SETTINGS_GROUP", "Analysis", "ExportTask", "Options", "RemoveTask", "ScanTask",
           "register"]

MENU = "Crypto Finder"
SETTINGS_GROUP = "crypto_finder"
CACHE_KEY = "crypto_finder.analysis"
PQC_FAMILIES = frozenset({"mlkem", "mldsa"})

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()
_LAST_WARNINGS: List[Tuple[str, ...]] = [()]
_GETTERS = {"boolean": "get_bool", "string": "get_string", "number": "get_integer"}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(dict(props))) is False and \
                not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


class Options:
    """Reads the settings (for a view: resource scope first) and validates them."""

    @staticmethod
    def from_settings(bv=None) -> ScanOptions:
        values: Dict[str, Any] = {}
        try:
            settings = bn.Settings()
        except Exception:  # pragma: no cover - settings backend unavailable
            return ScanOptions()
        for name, props in SETTINGS:
            # Each value is read with the getter of the type this plugin registered for it; when the getter
            # raises (an API difference), the setting is left out and its default is used.
            try:
                if settings.contains(_key(name)):
                    values[name] = getattr(settings, _GETTERS[props["type"]])(_key(name), bv)
            except Exception:
                continue
        options, warnings = options_from_values(values)
        if warnings != _LAST_WARNINGS[0]:
            _LAST_WARNINGS[0] = warnings
            for warning in warnings:
                adapter.log("warn", warning)
        return options


def _file_name(bv) -> str:
    raw = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return raw.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _title(bv) -> str:
    return f"{MENU}: {_file_name(bv)}"


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        _show(text, level)


def _show(text: str, level: str) -> None:
    adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


def _timestamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- per-view state


@dataclass(frozen=True)
class Analysis:
    inventory: Inventory
    file_info: Dict[str, Any]


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _layout_key(bv, options: ScanOptions) -> Tuple:
    """What a cached analysis depends on: the layout, the analysis state, the function count and the scan options."""
    segments = tuple((s.start, s.end, getattr(s, "data_offset", 0), getattr(s, "data_length", 0))
                     for s in (getattr(bv, "segments", None) or []))
    return (getattr(bv, "view_type", ""), getattr(bv, "start", 0), getattr(bv, "end", 0), segments,
            adapter.analysis_busy(bv), adapter.function_count(bv), options.analysis_key())


def _session(bv) -> Optional[Dict]:
    data = getattr(bv, "session_data", None)
    return data if isinstance(data, dict) else None


def cached_analysis(bv, options: ScanOptions) -> Optional[Analysis]:
    """The analysis of ``bv`` from an earlier command of this session (``None`` if absent or stale)."""
    data = _session(bv)
    entry = data.get(CACHE_KEY) if data is not None else None
    if not entry or entry[0] != _layout_key(bv, options):
        return None
    return entry[1]


def _cache(bv, options: ScanOptions, analysis: Analysis) -> None:
    data = _session(bv)
    if data is not None:
        try:
            data[CACHE_KEY] = (_layout_key(bv, options), analysis)
        except Exception as exc:  # the session store is an optimization only
            adapter.log("debug", f"could not cache the analysis: {exc}")


def _launch(bv, make: "Union[_Task, Callable[[], _Task]]") -> Optional["_Task"]:
    """Start a task unless another task of this plugin is running on ``bv``.

    ``make`` builds the task, and it is called only after the view is
    reserved: creating a background task already shows it in the status bar,
    so a refused command must not create one.  A task that was created but is
    refused or fails to start is finished, so no status-bar entry is left.
    """
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        if isinstance(make, _Task):
            make.finish()
        _notify(f"{MENU} is already running on {_file_name(bv)}. Wait for it to finish (or cancel it in the status "
                "bar) and try again.", level="warn")
        return None
    task: Optional[_Task] = None
    try:
        task = make if isinstance(make, _Task) else make()
        task.guard = key
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        if task is not None:
            try:
                task.finish()
            except Exception as exc:  # pragma: no cover - finishing a task that never ran
                adapter.log("debug", f"could not finish the task: {exc}")
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str, options: Optional[ScanOptions] = None) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.budget = Budget()
        self.guard: Optional[object] = None
        self.completed = False
        self.analysis: Optional[Analysis] = None
        #: Whether the session's cached analysis may be used (read-only commands only).
        self.use_cache = True
        #: Message boxes to show once the task has released the view: ``(text, level)``.
        self.messages: List[Tuple[str, str]] = []

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def _say(self, text: str, *, level: str = "info") -> None:
        """Log ``text`` now and show it in a message box (in the UI) after the view is released."""
        adapter.log(level, text)
        if adapter.ui_enabled():
            self.messages.append((text, level))

    def run(self) -> None:
        try:
            adapter.sync_labels(self.bv)  # the labels follow the stored state (Undo and Redo change it)
            self._run()
        except ScanCancelled:
            adapter.log("warn", "cancelled; nothing was changed by the part that did not finish")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                self.messages.append(("The command failed; the details are in the log.", "error"))
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)
        # A message box waits for the user; it is shown only after the per-view guard is released, so other
        # commands on this view are not refused while it is open, and after the task is finished, so the task
        # does not stay in the status bar until the box is closed (finish() may be called again afterwards).
        if self.messages:
            self.finish()
        for text, level in self.messages:
            try:
                _show(text, level)
            except Exception as exc:
                adapter.log("warn", f"could not show a message box: {exc}")

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    # -- analysis

    def _regions(self, limits: List[Limit], skipped: Dict[str, int]) -> List[Tuple[Region, Any]]:
        bv = self.bv
        pairs: List[Tuple[Region, Any]] = []
        if self.options.scan_data:
            pairs += [(region, bv) for region in adapter.mapped_regions(bv)]
        if self.options.scan_unmapped:
            regions, note = adapter.unmapped_regions(bv)
            if note:
                limits.append(Limit("unmapped", note))
                skipped["unmapped scans skipped"] = 1
            raw = adapter.raw_view(bv) if regions else None
            pairs += [(region, raw) for region in regions] if raw is not None else []
        kept, cut = clip_regions([region for region, _view in pairs], self.budget.total_scan_bytes)
        limits.extend(cut)
        views = {(region.kind, region.start): view for region, view in pairs}
        return [(region, views[(region.kind, region.start)]) for region in kept]

    def _analyze(self) -> Analysis:
        cached = cached_analysis(self.bv, self.options) if self.use_cache else None
        if cached is not None:
            self.analysis = cached
            return cached
        bv = self.bv
        self._progress("Generating signatures")
        catalog = adapter.catalog()
        limits: List[Limit] = []
        skipped: Dict[str, int] = {}
        if self.options.scan_code and adapter.analysis_busy(bv):
            limits.append(Limit("analysis-running", "auto-analysis was still running, so functions found later are "
                                                    "not scored; run the command again when analysis has finished"))
        hits, pqc_hits = [], []
        scanned = 0
        regions = self._regions(limits, skipped)
        total = sum(region.length for region, _view in regions) or 1
        tally = ScanTally()  # one set of caps for the whole run, not one per region
        budget = self.budget.scan()
        for region, view in regions:
            done = scanned

            def progress(count: int, done: int = done) -> None:
                self._progress(f"Scanning for tables ({(done + count) * 100 // total}%)")

            result = scan_region(region, adapter.reader(view), catalog, budget, self._cancelled, progress,
                                 pqc=self.options.scan_pqc, tally=tally)
            hits.extend(h for h in result.hits if self.options.scan_pqc or
                        not set(catalog.patterns[h.pid].families) <= PQC_FAMILIES)
            pqc_hits.extend(result.pqc)
            limits.extend(result.limits)
            scanned += result.bytes_scanned
        findings = []
        facts_report = adapter.FactsReport()
        if self.options.scan_code:
            facts = adapter.function_facts(bv, self.options.max_functions, self.budget, facts_report,
                                           self._cancelled, self._progress)
            findings = analyze_functions(facts, catalog, self._cancelled)
            skipped.update(facts_report.skipped())
            for limit in facts_report.limits(self.budget):
                adapter.log("warn", limit.detail)
                limits.append(limit)
        mapped = [(h.address, h.matched_bytes) for h in hits if h.region_kind != "unmapped"]
        mapped += [(h.address, h.length) for h in pqc_hits if h.region_kind != "unmapped"]
        self._progress("Reading table references")
        capped: List[int] = []
        refs = adapter.table_refs(bv, mapped, self.budget, self._cancelled, capped) if self.options.scan_code else {}
        if capped:
            limit = Limit("code-refs", f"{adapter.count_noun(len(capped), 'table has', 'tables have')} "
                                       f"{self.budget.code_refs} or more code references "
                                       f"(at most {self.budget.code_refs} are read per table); the functions that "
                                       "use them may be listed incompletely")
            adapter.log("warn", limit.detail)
            limits.append(limit)
        self._progress("Hashing the file")
        sha256 = adapter.sha256_of_file(bv, self._cancelled)
        stats = {"bytes scanned": scanned, "regions": len(regions), "patterns": len(catalog.patterns),
                 "functions scored": facts_report.scanned}
        self._progress("Building the inventory")
        inventory = build_inventory(catalog, hits, pqc_hits, findings, refs, skipped, limits, stats, self._cancelled)
        cut = [a for a in inventory.algorithms if a.locations_dropped]
        if cut:
            adapter.log("warn", f"{adapter.count_noun(len(cut), 'algorithm lists', 'algorithms list')} only "
                                f"their first {MAX_LOCATIONS} locations (tables, including file offsets, first); "
                                "the JSON report and the CBOM give the total")
        analysis = Analysis(inventory, adapter.file_info(bv, sha256))
        _cache(bv, self.options, analysis)
        self.analysis = analysis
        return analysis

    def _report(self, inventory: Inventory, applied=()) -> None:
        if not self.options.show_report:
            return
        title = _title(self.bv)
        name = _file_name(self.bv)
        level = self.options.min_confidence
        adapter.show_report(self.bv, title, markdown_report(inventory, title, name, level, applied),
                            plaintext_report(inventory, title, name, level, applied))


class ScanTask(_Task):
    """Scan the view; ``apply`` annotates it (one undo step) and stores the state."""

    def __init__(self, bv, *, apply: bool, options: Optional[ScanOptions] = None) -> None:
        super().__init__(bv, "scanning" if apply else "scanning (no changes)", options)
        self.apply = apply
        self.use_cache = not apply  # annotations always come from a fresh scan
        self.summary: Optional[adapter.ApplySummary] = None

    def _run(self) -> None:
        analysis = self._analyze()
        inventory = analysis.inventory
        applied: List[Tuple[str, str]] = []
        if self.apply:
            if self._cancelled():
                raise ScanCancelled("cancelled before annotating")
            kinds = ("raw",) if adapter.is_raw(self.bv) else ("segment",)
            plan = annotation_plan(inventory, self.options.min_confidence, adapter.view_order(self.bv), kinds)
            document = report_json(inventory, analysis.file_info, self.options.as_dict())
            self.summary = adapter.apply_plan(self.bv, plan, document, render=self.options.render_constants,
                                              budget=self.budget, progress=self._progress, cancelled=self._cancelled)
            if self.summary.cancelled:
                return
            applied = self.summary.rows()
        found = [a.name for a in inventory.algorithms if a.level >= self.options.min_confidence]
        adapter.log("info", f"{_file_name(self.bv)}: " + (", ".join(found) if found else "no algorithms found at "
                                                          f"{self.options.min_confidence.label} confidence or above"))
        self._report(inventory, applied)
        self.completed = True


class ExportTask(_Task):
    """Write the JSON report (``kind`` ``"json"``) or the CycloneDX CBOM (``"cbom"``) to ``path``."""

    def __init__(self, bv, kind: str, path: str, options: Optional[ScanOptions] = None) -> None:
        if kind not in ("json", "cbom"):  # checked before the task exists, so no status-bar entry is left behind
            raise ValueError(f"unknown export kind {kind!r}")
        super().__init__(bv, "exporting", options)
        self.kind = kind
        self.path = path

    def _run(self) -> None:
        analysis = self._analyze()
        if self.kind == "json":
            document = report_json(analysis.inventory, analysis.file_info, self.options.as_dict())
        else:
            document = cbom(analysis.inventory, analysis.file_info, __version__, _timestamp(),
                            self.options.min_confidence)
        target = Path(self.path)
        try:
            target.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
                              newline="\n")
        except OSError as exc:
            self._say(f"Could not write {target}: {exc}", level="error")
            return
        what = "JSON report" if self.kind == "json" else "CycloneDX CBOM"
        self._say(f"Wrote the {what} of {_file_name(self.bv)} to {target}.")
        self.completed = True


class RemoveTask(_Task):
    def __init__(self, bv, options: Optional[ScanOptions] = None) -> None:
        super().__init__(bv, "removing annotations", options)
        self.summary: Optional[adapter.RemoveSummary] = None

    def _run(self) -> None:
        self.summary = adapter.remove_annotations(self.bv, progress=self._progress, cancelled=self._cancelled)
        data = _session(self.bv)
        if data is not None:
            data.pop(CACHE_KEY, None)
        name = _file_name(self.bv)
        s = self.summary
        if s.total:
            text = (f"Removed from {name}: {s.symbols} names, {s.types} table types, {s.data_tags} table tags, "
                    f"{s.function_tags} function tags and {s.comments} comments.")
        else:
            text = f"No {MENU} annotations were found in {name}; nothing was removed."
        if s.state_unreadable:
            text += " The stored state could not be read, so names and types were left alone."
        self._say(text)
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def scan_command(bv) -> Optional[ScanTask]:
    """Command: find the algorithms and annotate the view."""
    if bv is None:
        raise ValueError("Scan and Annotate needs a view")
    return _launch(bv, lambda: ScanTask(bv, apply=True))  # type: ignore[return-value]


def report_command(bv) -> Optional[ScanTask]:
    """Command: find the algorithms and show the report without changing the view."""
    options = dataclasses.replace(Options.from_settings(bv), show_report=True)
    return _launch(bv, lambda: ScanTask(bv, apply=False, options=options))  # type: ignore[return-value]


def _export(bv, kind: str, prompt: str, extension: str, suffix: str) -> Optional[ExportTask]:
    path = bn.get_save_filename_input(prompt, extension, f"{_file_name(bv)}{suffix}")
    if not path:
        adapter.log("info", "no file was chosen; nothing was written")
        return None
    return _launch(bv, lambda: ExportTask(bv, kind, str(path)))  # type: ignore[return-value]


def export_json_command(bv) -> Optional[ExportTask]:
    """Command: save the JSON report."""
    return _export(bv, "json", "Export the JSON report to", "JSON (*.json)", ".crypto-finder.json")


def export_cbom_command(bv) -> Optional[ExportTask]:
    """Command: save a CycloneDX 1.6 CBOM."""
    return _export(bv, "cbom", "Export the CycloneDX CBOM to", "CycloneDX JSON (*.cdx.json *.json)", ".cbom.cdx.json")


def remove_command(bv) -> Optional[RemoveTask]:
    """Command: remove everything the plugin added (asks first in the UI; one undo step)."""
    if adapter.ui_enabled():
        answer = bn.show_message_box(MENU, "Remove the names, types, tags, comment lines and constant labels that "
                                     f"{MENU} added to this view? Undo restores them.",
                                     bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        if answer != bn.MessageBoxButtonResult.YesButton:
            return None
    return _launch(bv, lambda: RemoveTask(bv))  # type: ignore[return-value]


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("register", "Scan and Annotate", "Find crypto algorithms by their constants and annotate the view",
     scan_command, _has_view),
    ("register", "Show Report (No Changes)", "List the crypto algorithms found without changing the view",
     report_command, _has_view),
    ("register", "Export JSON Report...", "Save the crypto inventory as a JSON report", export_json_command,
     _has_view),
    ("register", "Export CycloneDX CBOM...", "Save the crypto inventory as a CycloneDX 1.6 CBOM",
     export_cbom_command, _has_view),
    ("register", "Remove Annotations", "Remove the names, types, tags, comments and labels this plugin added",
     remove_command, _has_view),
)


def register() -> None:
    """Register settings, commands and the view event once; later calls do nothing.

    The constant renderer is not registered here: the adapter registers it
    when the first labels are published, so binaries the plugin never touched
    do not pay for a Python callback on every constant.
    """
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
    try:
        bn.BinaryViewType.add_binaryview_finalized_event(adapter.on_view_ready)
    except Exception as exc:
        adapter.log("warn", f"labels of reopened databases appear after the next scan: {exc}")
