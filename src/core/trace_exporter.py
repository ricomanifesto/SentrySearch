"""
Trace Exporter for SentrySearch-Annotator Integration

Captures detailed traces of the threat intelligence generation process including:
- Quality validation steps
- Web search sources and metadata

Exports traces in the format expected by SentrySearch-Annotator tool.
"""

from collections.abc import Callable
import json
import time
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
import logging

from src.core.generation_run import GenerationRun, StageSpan
from src.domain.versioning import (
    CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT,
    EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT,
    TRACE_SCHEMA_VERSION,
    resolve_source_revision,
)

logger = logging.getLogger(__name__)


class TraceExporter:
    """Exports SentrySearch execution traces for annotator tool integration"""

    def __init__(
        self,
        export_dir: str = "./traces",
        *,
        monotonic_clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], datetime] | None = None,
    ):
        """Initialize trace exporter

        Args:
            export_dir: Directory to export trace files
            monotonic_clock: Optional monotonic clock source for elapsed durations
            wall_clock: Optional wall-clock source for human timestamps
        """
        self.export_dir = Path(export_dir)
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self._monotonic_clock = monotonic_clock
        self._wall_clock = wall_clock
        self._current_trace: ContextVar[Optional[Dict[str, Any]]] = ContextVar(
            f"trace_{id(self)}", default=None
        )

    def _now_mono(self) -> float:
        return self._monotonic_clock() if self._monotonic_clock is not None else time.monotonic()

    def _now_wall(self) -> datetime:
        return self._wall_clock() if self._wall_clock is not None else datetime.now(timezone.utc)

    @property
    def current_trace(self) -> Optional[Dict[str, Any]]:
        return self._current_trace.get()

    @current_trace.setter
    def current_trace(self, value: Optional[Dict[str, Any]]) -> None:
        self._current_trace.set(value)

    def start_trace(self, tool_name: str) -> str:
        """Start a new trace for threat intelligence generation

        Args:
            tool_name: Name of the threat/tool being analyzed

        Returns:
            Trace ID for this execution
        """
        trace_id = str(uuid.uuid4())
        self.current_trace = new_trace(
            trace_id,
            tool_name,
            self._now_wall(),
            start_mono=self._now_mono(),
        )

        logger.debug("Started trace %s for %s", trace_id, tool_name)
        return trace_id

    def log_stage_start(self, stage_name: str):
        """Log the start of a processing stage"""
        if self.current_trace and stage_name in self.current_trace["stages"]:
            stage_data = self.current_trace["stages"][stage_name]
            stage_data["start_time"] = self._now_wall()
            stage_data["_start_mono"] = self._now_mono()

    def log_stage_end(self, stage_name: str, **kwargs):
        """Log the end of a processing stage with optional metadata"""
        if self.current_trace and stage_name in self.current_trace["stages"]:
            stage_data = self.current_trace["stages"][stage_name]
            stage_data["end_time"] = self._now_wall()
            end_mono = self._now_mono()
            stage_data["_end_mono"] = end_mono

            if isinstance(stage_data.get("_start_mono"), (int, float)):
                duration = max(0.0, end_mono - stage_data["_start_mono"])
                stage_data["duration_ms"] = int(duration * 1000)
            elif "start_time" in stage_data:
                duration = max(
                    0.0, (stage_data["end_time"] - stage_data["start_time"]).total_seconds()
                )
                stage_data["duration_ms"] = int(duration * 1000)

            # Add any additional metadata
            stage_data.update(kwargs)

    def log_threat_characteristics(self, characteristics: Dict[str, Any]):
        """Log extracted threat characteristics"""
        if self.current_trace:
            self.current_trace["threat_characteristics"] = threat_characteristics(
                characteristics, self.current_trace["tool_name"]
            )

    def log_web_search_sources(self, sources: List[Dict]):
        """Log web search sources used"""
        if self.current_trace:
            self.current_trace["web_search_sources"] = sources

    def log_model_tool_events(self, events: List[Dict]):
        """Log sanitized hosted-tool execution metadata from the model response."""
        if self.current_trace:
            self.current_trace["model_tool_events"] = events

    def log_final_guidance(self, guidance: str):
        """Log final threat intelligence guidance"""
        if self.current_trace:
            self.current_trace["final_guidance"] = guidance

    def log_quality_metrics(self, metrics: Dict):
        """Log quality validation metrics"""
        if self.current_trace:
            self.current_trace["quality_metrics"] = metrics

    def log_error(self, error: str, stage: str | None = None):
        """Log an error during processing"""
        if self.current_trace:
            error_entry = {
                "error": error,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "stage": stage,
            }
            self.current_trace["errors"].append(error_entry)

    def log_warning(self, warning: str, stage: str | None = None):
        """Log a warning during processing"""
        if self.current_trace:
            warning_entry = {
                "warning": warning,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "stage": stage,
            }
            self.current_trace["warnings"].append(warning_entry)

    # Keep the legacy keyword accepted without exporting the full profile.
    def complete_trace(self, final_profile: Optional[Dict] = None) -> str:  # noqa: V107
        """Complete the current trace and export to file

        Args:
            final_profile: Complete threat intelligence profile (optional)

        Returns:
            Path to exported trace file
        """
        trace = self.current_trace
        if not trace:
            raise ValueError("No active trace to complete")

        trace_for_export = finalize_trace(
            trace,
            self._now_wall(),
            completed_mono=self._now_mono(),
        )
        filepath = self.export(trace_for_export)

        # Reset current trace
        self.current_trace = None

        return filepath

    def export(self, trace_for_export: Dict[str, Any]) -> str:
        """Write one finalized trace and return its path."""

        filepath = self.export_dir / f"trace_{trace_for_export['trace_id']}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(trace_for_export, f, indent=2, default=str)
        logger.debug("Exported trace to %s", filepath)
        return str(filepath)

    def _infer_threat_type(self, characteristics: Dict) -> str:
        return _infer_threat_type(characteristics)

    def _serialize_datetimes(self, obj):
        _serialize_datetimes(obj)

    def _check_for_flags(self, trace: Dict[str, Any]) -> tuple:
        return _check_for_flags(trace)


def new_trace(
    trace_id: str,
    tool_name: str,
    timestamp: datetime,
    *,
    start_mono: float | None = None,
) -> Dict[str, Any]:
    """The in-progress trace structure at the start of one generation."""

    init_stage: Dict[str, Any] = {"start_time": timestamp}
    if start_mono is not None:
        init_stage["_start_mono"] = start_mono
    trace: Dict[str, Any] = {
        "trace_id": trace_id,
        "timestamp": timestamp.isoformat(),
        "tool_name": tool_name,
        "start_time": timestamp,
        "schema_version": TRACE_SCHEMA_VERSION,
        "source_revision": resolve_source_revision(),
        "claim_attribution_schema_version": CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT,
        "evidence_admissibility_schema_version": EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT,
        # Processing stages
        "stages": {
            "initialization": init_stage,
            "web_search": {},
            "quality_validation": {},
            "completion": {},
        },
        # Results storage
        "threat_characteristics": None,
        "final_guidance": "",
        "web_search_sources": [],
        "model_tool_events": [],
        "quality_metrics": {},
        "processing_times": {},
        "errors": [],
        "warnings": [],
    }
    if start_mono is not None:
        trace["_start_mono"] = start_mono
    return trace


def threat_characteristics(characteristics: Dict[str, Any], tool_name: str) -> Dict[str, Any]:
    return {
        "threat_name": characteristics.get("threat_name", tool_name),
        "threat_type": _infer_threat_type(characteristics),
        "attack_vectors": characteristics.get("attack_vectors", []),
        "target_assets": characteristics.get("target_assets", []),
        "behavior_patterns": characteristics.get("behavior_patterns", []),
        "time_characteristics": characteristics.get("time_characteristics", "persistent"),
    }


def finalize_trace(
    trace: Dict[str, Any],
    completed_at: datetime,
    *,
    completed_mono: float | None = None,
) -> Dict[str, Any]:
    """Close a trace at ``completed_at`` and return its serialized export copy."""

    trace["stages"]["completion"]["end_time"] = completed_at
    if completed_mono is not None and isinstance(trace.get("_start_mono"), (int, float)):
        total_duration = max(0.0, completed_mono - trace["_start_mono"])
    else:
        total_duration = max(0.0, (completed_at - trace["start_time"]).total_seconds())
    trace["processing_time_ms"] = int(total_duration * 1000)

    # Auto-flag problematic traces
    is_flagged, flag_reasons = _check_for_flags(trace)
    trace["is_flagged"] = is_flagged
    trace["flag_reasons"] = flag_reasons

    # Clean up internal fields
    trace_for_export = trace.copy()
    trace_for_export.pop("start_time", None)
    trace_for_export.pop("_start_mono", None)
    trace_for_export["stages"] = {
        name: {k: v for k, v in stage_data.items() if k not in {"_start_mono", "_end_mono"}}
        for name, stage_data in trace["stages"].items()
    }

    # Convert datetime objects to ISO strings
    _serialize_datetimes(trace_for_export)
    return trace_for_export


def _apply_stage(stage_data: Dict[str, Any], span: StageSpan) -> None:
    if span.started_at is not None:
        stage_data["start_time"] = span.started_at
    if span.ended_at is not None:
        stage_data["end_time"] = span.ended_at
        duration_ms = span.duration_ms()
        if duration_ms is not None:
            stage_data["duration_ms"] = duration_ms
        stage_data.update(span.metadata)


def project_trace(run: GenerationRun) -> Dict[str, Any]:
    """The exported trace for one generation, computed after it ends."""

    started_at = run.started_at or datetime.now(timezone.utc)
    trace = new_trace(run.run_id, run.tool_name, started_at, start_mono=run.started_mono)
    for name, span in run.stages.items():
        if name in trace["stages"]:
            _apply_stage(trace["stages"][name], span)
    if run.tool_events:
        trace["model_tool_events"] = run.tool_events
    if run.quality_metrics is not None:
        trace["quality_metrics"] = run.quality_metrics
    if run.error is not None:
        trace["errors"].append(
            {
                "error": run.error,
                "timestamp": (run.error_at or started_at).isoformat(),
                "stage": "main_process",
            }
        )
    if run.completed_profile:
        trace["threat_characteristics"] = threat_characteristics(
            run.core_metadata or {}, run.tool_name
        )
        trace["final_guidance"] = run.final_guidance
        if run.validator_sources:
            trace["web_search_sources"] = run.validator_sources
    completed_mono = run.completed_mono if run.completed_mono is not None else run.error_mono
    return finalize_trace(trace, run.completed_at or started_at, completed_mono=completed_mono)


def _infer_threat_type(characteristics: Dict) -> str:
    """Infer threat type from characteristics"""
    category = characteristics.get("category", "").lower()

    threat_type_mapping = {
        "rat": "malware",
        "backdoor": "malware",
        "trojan": "malware",
        "ransomware": "ransomware",
        "botnet": "bot",
        "apt": "apt",
        "phishing": "phishing",
    }

    return threat_type_mapping.get(category, "malware")


def _serialize_datetimes(obj):
    """Recursively serialize datetime objects to ISO strings"""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, datetime):
                obj[key] = value.isoformat() + "Z"
            elif isinstance(value, (dict, list)):
                _serialize_datetimes(value)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, datetime):
                obj[i] = item.isoformat() + "Z"
            elif isinstance(item, (dict, list)):
                _serialize_datetimes(item)


def _check_for_flags(trace: Dict[str, Any]) -> tuple:
    """Check if trace should be flagged for review"""
    flags = []

    # Check for processing errors
    if trace.get("errors"):
        flags.append("processing_errors")

    # Check for insufficient guidance
    final_guidance = trace.get("final_guidance", "").strip()
    if not final_guidance or len(final_guidance) < 100:
        flags.append("insufficient_guidance")

    return len(flags) > 0, flags


def get_trace_exporter(export_dir: str = "./traces") -> TraceExporter:
    """Create an exporter whose lifecycle is owned by one generator instance."""

    return TraceExporter(export_dir)
