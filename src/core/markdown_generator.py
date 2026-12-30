"""
Markdown generator for converting threat intelligence JSON to readable format
"""

import logging
import re
from itertools import pairwise
from datetime import datetime
from typing import Any, Mapping

from markdown_it import MarkdownIt

from src.core.evidence_admissibility import reader_evidence_admissibility
from src.core.evidence_grounding import summarize_evidence_gaps
from src.core.profile_tables import flatten
from src.core.research_plan import METHODS
from src.core.source_ledger import attribution_status
from src.core.source_urls import markdown_link_target, markdown_url_link
from src.domain.reports import ClaimAttributionStatus

logger = logging.getLogger(__name__)


def format_date(date_str: str) -> str:
    """Format date strings consistently"""
    if not date_str:
        return "Unknown"

    try:
        # Try to parse and reformat the date
        date_obj = datetime.strptime(date_str, "%Y-%m-%d")
        return date_obj.strftime("%B %d, %Y")
    except ValueError:
        # If parsing fails, return the original string
        return date_str


def format_quality_score(score: float | None) -> str:
    """Format a quality score with a descriptive rating."""
    if score is None:
        return "Not scored (evaluator unavailable)"
    if score >= 4.5:
        return f"{score}/5.0 (Excellent)"
    elif score >= 4.0:
        return f"{score}/5.0 (Good)"
    elif score >= 3.5:
        return f"{score}/5.0 (Acceptable)"
    elif score >= 3.0:
        return f"{score}/5.0 (Needs Improvement)"
    else:
        return f"{score}/5.0 (Poor)"


_CAMEL_CASE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _humanize_section_name(section_name: str) -> str:
    """Turn a camel-case profile key into a readable table label."""

    words = _CAMEL_CASE_BOUNDARY.sub(" ", section_name)
    return words.replace("_", " ").title()


def _source_text(value: Any) -> str:
    """Keep quoted snapshot text from creating Markdown links or HTML."""
    return re.sub(r"([\\[\]()<>`*_])", r"\\\1", " ".join(str(value).splitlines()))


def _markdown_table_cell(value: Any) -> str:
    """Keep dynamic values inside one Markdown table cell."""

    return str(value).replace("\n", " ").replace("|", r"\|")


def _format_verdict_label(verdict: Any) -> str:
    """Format a v2 binary evaluation gate verdict as an uppercase label."""

    normalized = str(verdict or "unavailable").strip().lower()
    mapping = {
        "pass": "PASS",
        "needs_enhancement": "NEEDS ENHANCEMENT",
        "fail": "FAIL",
        "unavailable": "UNAVAILABLE",
    }
    return mapping.get(normalized, normalized.upper() or "UNAVAILABLE")


def format_quality_gate(quality: Mapping[str, Any]) -> str:
    """Format a concise header summary for a v2 binary quality assessment."""

    verdict_label = _format_verdict_label(quality.get("verdict"))
    checks_passed = quality.get("checks_passed")
    checks_total = quality.get("checks_total")
    blocking_failures = int(quality.get("blocking_failures", 0) or 0)
    advisory_failures = int(quality.get("advisory_failures", 0) or 0)

    if checks_passed is None or checks_total is None:
        return f"{verdict_label} (evaluator unavailable)"
    details = [f"{checks_passed}/{checks_total} checks passed"]
    if blocking_failures:
        details.append(f"{blocking_failures} blocking")
    if advisory_failures:
        details.append(f"{advisory_failures} advisory")
    return f"{verdict_label} ({', '.join(details)})"


def _render_v2_quality_assessment(quality: Mapping[str, Any]) -> str:
    """Render a v2 deterministic + binary criterion quality assessment appendix."""

    summary = quality.get("summary", {})
    section_validations = quality.get("section_validations", {})
    verdict_label = _format_verdict_label(quality.get("verdict"))
    checks_passed = quality.get("checks_passed")
    checks_total = quality.get("checks_total")
    checks_display = (
        f"{checks_passed}/{checks_total}"
        if checks_passed is not None and checks_total is not None
        else "Unavailable"
    )
    blocking_failures = int(quality.get("blocking_failures", 0) or 0)
    advisory_failures = int(quality.get("advisory_failures", 0) or 0)
    evaluated_sections = summary.get("evaluated_sections", 0)
    total_sections = summary.get("total_sections", len(section_validations))

    lines = [
        "## Quality Assessment Report",
        "",
        "### Summary",
        "",
        f"- **Quality Gate Verdict**: {verdict_label}",
        f"- **Checks Passed**: {checks_display}",
        f"- **Blocking Failures**: {blocking_failures}",
        f"- **Advisory Failures**: {advisory_failures}",
        f"- **Sections Evaluated**: {evaluated_sections}/{total_sections}",
        f"- **Sections Passed**: {summary.get('passed_sections', 0)}",
        f"- **Sections to Enhance**: {summary.get('enhance_sections', 0)}",
        f"- **Sections Failed**: {summary.get('failed_sections', 0)}",
        f"- **Sections Unavailable**: {summary.get('unavailable_sections', 0)}",
    ]

    if section_validations:
        lines.extend(
            [
                "",
                "### Section Criterion Checks",
                "",
                "| Section | Gate | Checks Passed | Blocking Failures | Action |",
                "|---------|------|---------------|-------------------|--------|",
            ]
        )
        for section_name, validation in sorted(section_validations.items()):
            label = _markdown_table_cell(_humanize_section_name(section_name))
            gate = _markdown_table_cell(_format_verdict_label(validation.get("verdict")))
            if validation.get("was_evaluated", True):
                section_checks = (
                    f"{validation.get('checks_passed', 0)}/{validation.get('checks_total', 0)}"
                )
                section_blocking = str(validation.get("blocking_failures", 0))
            else:
                section_checks = "Unavailable"
                section_blocking = "-"
            action = _markdown_table_cell(str(validation.get("recommendation", "UNKNOWN")))
            lines.append(f"| {label} | {gate} | {section_checks} | {section_blocking} | {action} |")

        failed_sections_with_checks: list[tuple[str, list[Mapping[str, Any]]]] = []
        for section_name, validation in sorted(section_validations.items()):
            failed_checks = [
                check
                for check in validation.get("checks", [])
                if isinstance(check, Mapping) and check.get("passed") is False
            ]
            if failed_checks:
                failed_sections_with_checks.append((section_name, failed_checks))

        if failed_sections_with_checks:
            lines.extend(["", "### Failed Criterion Findings"])
            for section_name, failed_checks in failed_sections_with_checks:
                lines.extend(["", f"#### {_humanize_section_name(section_name)}", ""])
                for check in failed_checks:
                    severity = str(check.get("severity", "advisory")).upper()
                    source = str(check.get("source", "judge"))
                    check_id = str(check.get("check_id", "check"))
                    check_label = str(check.get("label") or check_id)
                    finding = str(check.get("finding") or "Criterion did not pass.").strip()
                    lines.append(
                        f"- **[{severity} / {source}]** `{check_id}` ({check_label}): {finding}"
                    )

    recommendations = quality.get("recommendations", [])
    if recommendations:
        lines.extend(["", "### Improvement Recommendations", ""])
        lines.extend(
            f"{position}. {recommendation}"
            for position, recommendation in enumerate(recommendations[:5], start=1)
        )

    unverified = quality.get("unverified_recommendations", [])
    if unverified:
        lines.extend(["", "### Unverified Recommendations", ""])
        for item in unverified:
            if isinstance(item, Mapping):
                rec_text = str(item.get("recommendation") or "").strip()
                reason = str(item.get("reason") or "Unverified against admitted sources.").strip()
                if rec_text:
                    lines.append(f"- {rec_text} ({reason})")

    skipped_sections = quality.get("skipped_sections", [])
    if skipped_sections:
        lines.extend(["", "### Sections Not Evaluated", ""])
        lines.extend(
            f"- {_humanize_section_name(section_name)}" for section_name in skipped_sections
        )

    consistency = quality.get("consistency", {})
    if consistency:
        lines.extend(["", "### Cross-Section Consistency", ""])
        if consistency.get("was_evaluated", False):
            gate = "PASS" if consistency.get("passed") else "FAIL"
            c_passed = consistency.get("checks_passed", 0)
            c_total = consistency.get("checks_total", 4)
            lines.append(f"**Status**: {gate} ({c_passed}/{c_total} checks passed)")
            lines.extend(
                [
                    "",
                    f"- **Timeline Consistent**: {'PASS' if consistency.get('timeline_consistent') else 'FAIL'}",
                    f"- **Technical Claims Consistent**: {'PASS' if consistency.get('technical_claims_consistent') else 'FAIL'}",
                    f"- **Terminology Consistent**: {'PASS' if consistency.get('terminology_consistent') else 'FAIL'}",
                    f"- **Evidence Boundaries Respected**: {'PASS' if consistency.get('evidence_boundaries_respected') else 'FAIL'}",
                ]
            )
            inconsistencies = consistency.get("inconsistencies", [])
            if inconsistencies:
                lines.extend(["", "**Issues Found:**"])
                lines.extend(f"- {issue}" for issue in inconsistencies)
        else:
            lines.append("**Status**: Not evaluated")

    return "\n".join(lines)


def render_quality_assessment(quality: Mapping[str, Any]) -> str:
    """Render the inspectable quality summary for v2 binary or retained v1 profiles."""

    if quality.get("evaluation_schema_version") == 2:
        return _render_v2_quality_assessment(quality)

    summary = quality.get("summary", {})
    section_validations = quality.get("section_validations", {})
    lines = [
        "## Quality Assessment Report",
        "",
        "### Summary",
        "",
        f"- **Overall Quality Score**: {format_quality_score(quality.get('overall_score'))}",
        f"- **Sections Evaluated**: {summary.get('total_sections', 0)}",
        f"- **Sections Passed**: {summary.get('passed_sections', 0)}",
        f"- **Sections to Enhance**: {summary.get('enhance_sections', 0)}",
        f"- **Sections Failed**: {summary.get('failed_sections', 0)}",
        f"- **Sections Unavailable**: {summary.get('unavailable_sections', 0)}",
    ]

    if section_validations:
        lines.extend(
            [
                "",
                "### Section Scores",
                "",
                "| Section | Score | Status |",
                "|---------|-------|--------|",
            ]
        )
        for section_name, validation in sorted(section_validations.items()):
            overall = validation.get("scores", {}).get("overall")
            recommendation = str(validation.get("recommendation", "UNKNOWN"))
            label = _markdown_table_cell(_humanize_section_name(section_name))
            status = _markdown_table_cell(recommendation)
            score_label = (
                f"{overall:.1f}/5.0"
                if isinstance(overall, (int, float)) and not isinstance(overall, bool)
                else "Not scored"
            )
            lines.append(f"| {label} | {score_label} | {status} |")

    recommendations = quality.get("recommendations", [])
    if recommendations:
        lines.extend(["", "### Improvement Recommendations", ""])
        lines.extend(
            f"{position}. {recommendation}"
            for position, recommendation in enumerate(recommendations[:5], start=1)
        )

    unverified = quality.get("unverified_recommendations", [])
    if unverified:
        lines.extend(["", "### Unverified Recommendations", ""])
        for item in unverified:
            if isinstance(item, Mapping):
                rec_text = str(item.get("recommendation") or "").strip()
                reason = str(item.get("reason") or "Unverified against admitted sources.").strip()
                if rec_text:
                    lines.append(f"- {rec_text} ({reason})")

    skipped_sections = quality.get("skipped_sections", [])
    if skipped_sections:
        lines.extend(["", "### Sections Not Scored", ""])
        lines.extend(
            f"- {_humanize_section_name(section_name)}" for section_name in skipped_sections
        )

    consistency = quality.get("consistency", {})
    if consistency:
        lines.extend(["", "### Cross-Section Consistency", ""])
        consistency_score = consistency.get("consistency_score")
        if (
            consistency.get("was_evaluated", True)
            and isinstance(consistency_score, (int, float))
            and not isinstance(consistency_score, bool)
        ):
            lines.append(f"**Consistency Score**: {consistency_score}/5.0")
            inconsistencies = consistency.get("inconsistencies", [])
            if inconsistencies:
                lines.extend(["", "**Issues Found:**"])
                lines.extend(f"- {issue}" for issue in inconsistencies)
        else:
            lines.append("**Status**: Not evaluated")

    return "\n".join(lines)


_SOURCE_ID = re.compile(r"^S[1-9][0-9]*$")


def claim_citations(data: Mapping[str, Any]) -> dict[tuple[str, int], str]:
    """Citation suffix for each attributed high-risk claim, keyed by (field, index).

    Claims are stored rows, so the renderer places each citation beside the item
    it supports instead of searching rendered text for the claim later. Only a
    consistent attribution ledger produces citations.
    """

    tables = flatten(data)
    status, _ = attribution_status(tables)
    if status is not ClaimAttributionStatus.ATTRIBUTED:
        return {}
    citations: dict[tuple[str, int], str] = {}
    for record in tables.attributions:
        index = record.claim_index
        if record.claim_id is None or not isinstance(index, int):
            continue
        if record.evidence_role == "general_practice":
            suffix = " **General practice**"
        else:
            links = [
                f"[{source_id}](#source-{source_id})"
                for source_id in record.source_ids or ()
                if _SOURCE_ID.fullmatch(source_id)
            ]
            if not links:
                continue
            suffix = " " + " ".join(links)
        citations[(record.claim_field, index)] = suffix
    return citations


def _markdown_lines(markdown: str) -> list[str]:
    """Preserve line endings and match the parser's CR, LF and CRLF boundaries."""
    return re.split(r"(?<=\n)|(?<=\r)(?!\n)", markdown)


_SECTION_HEADING = re.compile(r"#{1,2}(?=[ \t\r\n]|$)")
_CODE_FENCE = re.compile(r"`{3,}(?=[^`]*$)|~{3,}")
_UNDERLINE = re.compile(r" {0,3}(?:-+|=+)[ \t]*[\r\n]*$")
# HTML blocks, and headings or fences that may belong to a list item above them.
_NEEDS_PARSER = re.compile(r"<| {1,3}(?:<|```|~~~|#{1,2}(?:[ \t\r\n]|$))")


def _top_level_headings(markdown: str, lines: list[str]) -> list[tuple[int, int]]:
    """Return the level and line of each top-level h1 and h2, as the Markdown parser sees them.

    Parsing a saved report takes most of the time needed to show it. Reports as we write
    them keep headings and fences at the start of a line, where the line alone decides.
    Anything that depends on its surroundings goes to the parser.
    """
    headings: list[tuple[int, int]] = []
    closing_fence: re.Pattern[str] | None = None
    after_text = False
    for number, line in enumerate(lines):
        if closing_fence:
            if closing_fence.match(line):
                closing_fence = None
            continue
        if _NEEDS_PARSER.match(line) or (after_text and _UNDERLINE.match(line)):
            return [
                (int(block.tag[1]), block.map[0])
                for block in MarkdownIt("commonmark").disable("inline").parse(markdown)
                if block.type == "heading_open"
                and block.map
                and not block.level
                and block.tag in {"h1", "h2"}
            ]
        if heading := _SECTION_HEADING.match(line):
            headings.append((heading.end(), number))
        elif fence := _CODE_FENCE.match(line):
            marker = fence.group()
            closing_fence = re.compile(rf" {{0,3}}{marker[0]}{{{len(marker)},}}[ \t]*[\r\n]*$")
        after_text = closing_fence is None and bool(line.strip(" \t\r\n"))
    return headings


def without_evaluation_markdown(markdown: str) -> str:
    """Hide generated scores while retaining narrative and following source sections."""
    if "**Quality " not in markdown and "## Quality Assessment Report" not in markdown:
        return markdown

    # Block positions let us slice the original text without rewriting citations
    # or treating headings in quotes and fenced examples as report sections.
    lines = _markdown_lines(markdown)
    headings = _top_level_headings(markdown, lines)
    header_end = next((start for level, start in headings if level == 2), len(lines))
    omitted: list[tuple[int, int]] = []
    header = "".join(lines[:header_end])
    for block in MarkdownIt("commonmark").disable("inline").parse(header):
        if block.level or not block.map:
            continue
        if block.type == "hr":
            break
        start, end = block.map
        if block.type == "paragraph_open" and end == start + 1:
            if lines[start].startswith(("**Quality Gate**: ", "**Quality Score**: ")):
                if end < len(lines) and not lines[end].strip():
                    end += 1
                omitted.append((start, end))
    for (_, start), (_, end) in pairwise([*headings, (0, len(lines))]):
        if (
            lines[start].rstrip() == "## Quality Assessment Report"
            and start + 2 < len(lines)
            and lines[start + 2].rstrip() == "### Summary"
        ):
            if end == len(lines) and start and not lines[start - 1].strip():
                start -= 1
            omitted.append((start, end))
    for start, end in reversed(omitted):
        del lines[start:end]
    return "".join(lines)


_PROFILE_DETAILS = (
    "## Profile Metadata",
    "## Evidence Coverage and Gaps",
    "## Web Search Sources & Research Methodology",
)
_PRIORITY_FINDINGS = {
    "## Technical Details",
    "## Command and Control",
    "## Threat Intelligence",
    "## Forensic Artifacts",
    "## Detection and Mitigation",
    "## Mitigation and Response",
}
_GUIDANCE = (
    "## Integration Guidance",
    "## Tool Lineage",
    "## Contextual Analysis",
    "## Operational Guidance",
)
_REFERENCES = "## References and Intelligence Sharing"
_APPENDICES = ("## Quality Assessment Report", "## Comprehensive Web Search Sources Analysis")


def _profile_sections(markdown: str, lines: list[str]) -> dict[str, int]:
    """Locate unique top-level sections, ignoring headings in quoted and fenced examples."""
    starts: dict[str, int] = {}
    for level, start in _top_level_headings(markdown, lines):
        if level == 1:
            if start != 0:
                return {}
            continue
        heading = lines[start].rstrip()
        if heading in starts:
            return {}
        starts[heading] = start
    return starts


def findings_first_markdown(markdown: str) -> str:
    """Move intact sections of a saved metadata-first profile for display only."""
    if not markdown.startswith("# Threat Intelligence Profile: "):
        return markdown
    metadata = markdown.find("## Profile Metadata")
    if metadata < 0 or markdown.find("## Tool Overview") < metadata:
        return markdown

    lines = _markdown_lines(markdown)
    starts = _profile_sections(markdown, lines)
    if "## Profile Metadata" not in starts or "## Tool Overview" not in starts:
        return markdown

    # Require the original generated order, allowing sparse sections and each
    # methodology's ordering of findings. Preserve custom documents verbatim.
    details = [name for name in _PROFILE_DETAILS if name in starts]
    findings = ["## Tool Overview", *(name for name in starts if name in _PRIORITY_FINDINGS)]
    references = [_REFERENCES] if _REFERENCES in starts else []
    guidance = [name for name in _GUIDANCE if name in starts]
    appendices = [name for name in _APPENDICES if name in starts]
    if list(starts) != details + findings + references + guidance + appendices:
        return markdown

    ends = [*list(starts.values())[1:], len(lines)]
    sections = {name: lines[start:end] for (name, start), end in zip(starts.items(), ends)}
    header = lines[: starts["## Profile Metadata"]]
    newline = lines[1] if lines[1] in {"\n", "\r", "\r\n"} else "\n"
    if (
        len(header) > 3
        and header[2].startswith("**Operational Evidence Safety**: ")
        and header[3].startswith("**Evidence Contract**: Schema ")
    ):
        sections["## Profile Metadata"].extend([header.pop(3), newline])

    order = findings + guidance + details + references + appendices
    parts = ["".join(header)]
    for name in order:
        if not parts[-1].endswith(("\r", "\n")):
            parts.append(newline)
        parts.append("".join(sections[name]))

    # A trailing open code fence or HTML block could swallow moved evidence.
    projected = "".join(parts)
    if list(_profile_sections(projected, _markdown_lines(projected))) != order:
        return markdown
    return projected


def generate_markdown(data):  # noqa: C901 - existing report sections
    """Generate markdown report from threat intelligence data"""

    if not data or not isinstance(data, dict):
        return "# Error\n\nNo valid threat intelligence data provided."

    md = []
    citations = claim_citations(data)

    def cite(field: str, index: int) -> str:
        return citations.get((field, index), "")

    try:
        # Header with core metadata
        logger.debug("Starting header section...")
        core = data.get("coreMetadata", {})

        md.append(f"# Threat Intelligence Profile: {core.get('name', 'Unknown Tool')}")
        md.append("")

        evidence = data.get("evidenceAdmissibility")
        if isinstance(evidence, Mapping):
            evidence = reader_evidence_admissibility(evidence)
            evidence_status = str(evidence.get("status") or "unassessed").replace("_", " ")
            md.append(f"**Operational Evidence Safety**: {evidence_status.title()}")
            md.append("")

        if "_quality_assessment" in data:
            quality = data["_quality_assessment"]
            if quality.get("evaluation_schema_version") == 2:
                md.append(f"**Quality Gate**: {format_quality_gate(quality)}")
            else:
                overall_score = quality.get("overall_score")
                md.append(f"**Quality Score**: {format_quality_score(overall_score)}")
            md.append("")

        md.append("---")
        md.append("")

        plan = data.get("researchPlan")
        research_method = METHODS.get(plan.get("methodology")) if isinstance(plan, dict) else None

        # Tool Overview
        logger.debug("Starting tool overview section...")
        overview = data.get("toolOverview", {})
        if isinstance(overview, dict):
            md.append("## Tool Overview")
            md.append("")
            md.append(f"**Description**: {overview.get('description', 'No description available')}")
            md.append("")
            md.append(f"**Primary Purpose**: {overview.get('primaryPurpose', 'Unknown')}")
            md.append("")
            md.append(f"**Target Audience**: {overview.get('targetAudience', 'Unknown')}")
            md.append("")

            # Known aliases
            aliases = overview.get("knownAliases", [])
            if aliases and isinstance(aliases, list):
                md.append("**Known Aliases**:")
                for alias in aliases:
                    md.append(f"- {alias}")
            md.append("")

            md.append(f"**First Seen**: {overview.get('firstSeen', 'Unknown')}")
            md.append("")
            md.append(f"**Last Updated**: {overview.get('lastUpdated', 'Unknown')}")
            md.append("")
            md.append(f"**Current Status**: {overview.get('currentStatus', 'Unknown')}")
            md.append("")

        # Reorder only complete generated sections, never headings parsed from source text.
        narrative_start = len(md)
        sections: dict[str, int] = {}
        # Technical Details
        logger.debug("Starting technical details section...")
        technical = data.get("technicalDetails", {})
        if isinstance(technical, dict):
            sections["Technical Details"] = len(md)
            md.append("## Technical Details")
            md.append("")
            architecture = str(technical.get("architecture") or "").strip()
            if architecture:
                md.append(f"**Architecture**: {architecture}")
                md.append("")

            # Operating Systems
            os_list = technical.get("operatingSystems", [])
            if os_list and isinstance(os_list, list):
                md.append("**Supported Operating Systems**:")
                for os in os_list:
                    md.append(f"- {os}")
            md.append("")

            # Dependencies
            deps = technical.get("dependencies", [])
            if deps and isinstance(deps, list):
                md.append("**Dependencies**:")
                for dep in deps:
                    md.append(f"- {dep}")
            md.append("")

            md.append(f"**Encryption**: {technical.get('encryption', 'Unknown')}")
            md.append("")
            md.append(f"**Obfuscation**: {technical.get('obfuscation', 'Unknown')}")
            md.append("")

            # Persistence mechanisms
            persistence = technical.get("persistence", [])
            if persistence and isinstance(persistence, list):
                md.append("**Persistence Mechanisms**:")
                for method in persistence:
                    md.append(f"- {method}")
            md.append("")

            # Capabilities
            capabilities = technical.get("capabilities", [])
            if capabilities and isinstance(capabilities, list):
                md.append("**Key Capabilities**:")
                for capability in capabilities:
                    md.append(f"- {capability}")
            md.append("")

        # Command and Control
        logger.debug("Starting C2 section...")
        c2 = data.get("commandAndControl", {})
        if isinstance(c2, dict):
            sections["Command and Control"] = len(md)
            md.append("## Command and Control")
            md.append("")

            md.append(f"**Communication Methods**: {c2.get('communicationMethods', 'Unknown')}")
            md.append("")

            # Common Commands
            commands = c2.get("commonCommands", [])
            if commands and isinstance(commands, list):
                md.append("**Common Commands**:")
                for cmd in commands:
                    md.append(f"- `{cmd}`")
                md.append("")

            # Command Protocols
            protocols = c2.get("commandProtocols", [])
            if protocols and isinstance(protocols, list):
                md.append("**Command Protocols**:")
                md.append("")
                for protocol in protocols:
                    if isinstance(protocol, dict):
                        md.append(f"**{protocol.get('protocolName', 'Unknown Protocol')}**")
                        md.append(f"- **Encoding**: {protocol.get('encoding', 'Unknown')}")
                        md.append(f"- **Encryption**: {protocol.get('encryption', 'Unknown')}")
                        md.append(
                            f"- **Detection Notes**: {protocol.get('detectionNotes', 'None')}"
                        )
                        md.append("")

            # Beaconing Patterns
            patterns = c2.get("beaconingPatterns", [])
            if patterns and isinstance(patterns, list):
                md.append("**Beaconing Patterns**:")
                md.append("")
                for pattern in patterns:
                    if isinstance(pattern, dict):
                        md.append(f"**Pattern**: {pattern.get('pattern', 'Unknown')}")
                        md.append(f"- **Frequency**: {pattern.get('frequency', 'Unknown')}")
                        indicators = pattern.get("indicators", [])
                        if indicators:
                            # Handle both string and dict indicators
                            indicator_strings = []
                            for indicator in indicators:
                                if isinstance(indicator, dict):
                                    # Extract meaningful string representation from dict
                                    if "value" in indicator:
                                        indicator_strings.append(indicator["value"])
                                    elif "indicator" in indicator:
                                        indicator_strings.append(indicator["indicator"])
                                    elif "name" in indicator:
                                        indicator_strings.append(indicator["name"])
                                    else:
                                        # Fallback to first string value found
                                        for v in indicator.values():
                                            if isinstance(v, str):
                                                indicator_strings.append(v)
                                                break
                                else:
                                    indicator_strings.append(str(indicator))
                            if indicator_strings:
                                md.append(f"- **Indicators**: {', '.join(indicator_strings)}")
                        md.append("")

        # Threat Intelligence
        logger.debug("Starting threat intelligence section...")
        threat_intel = data.get("threatIntelligence", {})
        if isinstance(threat_intel, dict):
            sections["Threat Intelligence"] = len(md)
            md.append("## Threat Intelligence")
            md.append("")

            # Risk Assessment
            risk = threat_intel.get("riskAssessment", {})
            if isinstance(risk, dict):
                md.append("### Risk Assessment")
                md.append("")
                md.append(f"**Overall Risk**: {risk.get('overallRisk', 'Unknown')}")
                md.append("")
                md.append(f"**Impact Rating**: {risk.get('impactRating', 'Unknown')}")
                md.append("")
                md.append(f"**Likelihood Rating**: {risk.get('likelihoodRating', 'Unknown')}")
                md.append("")

                risk_factors = risk.get("riskFactors", [])
                if risk_factors and isinstance(risk_factors, list):
                    md.append("**Risk Factors**:")
                    for index, factor in enumerate(risk_factors):
                        md.append(f"- {factor}{cite('riskFactors', index)}")
                    md.append("")

            # Entities
            entities = threat_intel.get("entities", {})
            if isinstance(entities, dict):
                # Threat Actors
                actors = entities.get("threatActors", [])
                if actors and isinstance(actors, list):
                    md.append("### Associated Threat Actors")
                    md.append("")
                    for actor in actors:
                        if isinstance(actor, dict):
                            md.append(f"**{actor.get('name', 'Unknown Actor')}**")
                            md.append(f"- **Attribution**: {actor.get('attribution', 'Unknown')}")
                            md.append(
                                f"- **Activity Timeframe**: {actor.get('activityTimeframe', 'Unknown')}"
                            )
                            md.append("")

                # Campaigns
                campaigns = entities.get("campaigns", [])
                if campaigns and isinstance(campaigns, list):
                    md.append("### Related Campaigns")
                    md.append("")
                    for campaign in campaigns:
                        if isinstance(campaign, dict):
                            md.append(f"**{campaign.get('name', 'Unknown Campaign')}**")
                            md.append(f"- **Timeframe**: {campaign.get('timeframe', 'Unknown')}")
                            sectors = campaign.get("targetSectors", [])
                            if sectors:
                                md.append(f"- **Target Sectors**: {', '.join(sectors)}")
                            md.append(
                                f"- **Geographic Focus**: {campaign.get('geographicFocus', 'Unknown')}"
                            )
                            md.append("")

        # Forensic Artifacts
        logger.debug("Starting forensic artifacts section...")
        forensics = data.get("forensicArtifacts", {})
        if isinstance(forensics, dict):
            sections["Forensic Artifacts"] = len(md)
            md.append("## Forensic Artifacts")
            md.append("")

            artifact_types = [
                ("fileSystemArtifacts", "File System Artifacts"),
                ("registryArtifacts", "Registry Artifacts"),
                ("networkArtifacts", "Network Artifacts"),
                ("memoryArtifacts", "Memory Artifacts"),
                ("logArtifacts", "Log Artifacts"),
            ]

            for key, title in artifact_types:
                artifacts = forensics.get(key, [])
                if artifacts and isinstance(artifacts, list):
                    md.append(f"### {title}")
                    md.append("")
                    for index, artifact in enumerate(artifacts):
                        md.append(f"- `{artifact}`{cite(key, index)}")
                    md.append("")

        # Detection and Mitigation
        logger.debug("Starting detection section...")
        detection = data.get("detectionAndMitigation", {})
        if isinstance(detection, dict):
            sections["Detection and Mitigation"] = len(md)
            md.append("## Detection and Mitigation")
            md.append("")

            # YARA Rules
            yara = detection.get("yaraRules", [])
            if yara and isinstance(yara, list):
                md.append("### YARA Rules")
                md.append("")
                for rule in yara:
                    md.append(f"- {rule}")
                md.append("")

            # Sigma Rules
            sigma = detection.get("sigmaRules", [])
            if sigma and isinstance(sigma, list):
                md.append("### Sigma Rules")
                md.append("")
                for rule in sigma:
                    md.append(f"- {rule}")
                md.append("")

            # IOCs
            iocs = detection.get("iocs", {})
            if isinstance(iocs, dict):
                md.append("### Indicators of Compromise (IOCs)")
                md.append("")

                ioc_types = [
                    ("hashes", "File Hashes"),
                    ("domains", "Malicious Domains"),
                    ("ips", "Malicious IP Addresses"),
                    ("urls", "Malicious URLs"),
                    ("filenames", "Malicious Filenames"),
                ]

                has_any_ioc = False
                for key, title in ioc_types:
                    ioc_list = iocs.get(key, [])
                    if ioc_list and isinstance(ioc_list, list):
                        has_any_ioc = True
                        md.append(f"**{title}**:")
                        for index, ioc in enumerate(ioc_list):
                            md.append(f"- `{ioc}`{cite(key, index)}")
                        md.append("")
                if not has_any_ioc:
                    md.append(
                        "- This report did not verify atomic indicators of compromise from captured sources."
                    )
                    md.append("")

            # Behavioral Indicators
            behavioral = detection.get("behavioralIndicators", [])
            if behavioral and isinstance(behavioral, list):
                md.append("### Behavioral Indicators")
                md.append("")
                for index, indicator in enumerate(behavioral):
                    md.append(f"- {indicator}{cite('behavioralIndicators', index)}")
                md.append("")

        # Continue with remaining sections...
        logger.debug("Processing remaining sections...")

        # Mitigation and Response
        mitigation = data.get("mitigationAndResponse", {})
        if isinstance(mitigation, dict):
            sections["Mitigation and Response"] = len(md)
            md.append("## Mitigation and Response")
            md.append("")

            section_types = [
                ("preventiveMeasures", "Preventive Measures"),
                ("detectionMethods", "Detection Methods"),
                ("responseActions", "Response Actions"),
                ("recoveryGuidance", "Recovery Guidance"),
            ]

            required_mitigation_absence = {
                "preventiveMeasures": "This report did not verify preventive measures from captured sources.",
                "detectionMethods": "This report did not verify detection methods from captured sources.",
                "responseActions": "This report did not verify incident response actions from captured sources.",
            }
            for key, title in section_types:
                items = mitigation.get(key, [])
                if items and isinstance(items, list):
                    md.append(f"### {title}")
                    md.append("")
                    for index, item in enumerate(items):
                        md.append(f"- {item}{cite(key, index)}")
                    md.append("")
                elif key in required_mitigation_absence:
                    md.append(f"### {title}")
                    md.append("")
                    md.append(f"- {required_mitigation_absence[key]}")
                    md.append("")

        if research_method and research_method.priority:
            ends = [*list(sections.values())[1:], len(md)]
            blocks = {name: md[start:end] for (name, start), end in zip(sections.items(), ends)}
            order = dict.fromkeys((*research_method.priority, *sections))
            md[narrative_start:] = [line for name in order for line in blocks.get(name, [])]

        # Integration
        integration = data.get("integration", {})
        if isinstance(integration, dict):
            md.append("## Integration Guidance")
            md.append("")
            md.append(
                f"**SIEM Integration**: {integration.get('siemIntegration', 'No guidance available')}"
            )
            md.append("")

            hunting_queries = integration.get("threatHuntingQueries", [])
            if hunting_queries and isinstance(hunting_queries, list):
                md.append("**Threat Hunting Queries**:")
                for query in hunting_queries:
                    md.append(f"- `{query}`")
                md.append("")

            md.append(
                f"**Automated Response**: {integration.get('automatedResponse', 'No guidance available')}"
            )
            md.append("")

        # Lineage
        lineage = data.get("lineage", {})
        if isinstance(lineage, dict):
            md.append("## Tool Lineage")
            md.append("")

            variants = lineage.get("variants", [])
            if variants and isinstance(variants, list):
                md.append("**Known Variants**:")
                for variant in variants:
                    md.append(f"- {variant}")
                md.append("")

            md.append(f"**Evolution**: {lineage.get('evolution', 'No evolution data available')}")
            md.append("")

            relationships = lineage.get("relationships", [])
            if relationships and isinstance(relationships, list):
                md.append("**Related Tools**:")
                for rel in relationships:
                    md.append(f"- {rel}")
                md.append("")

        # Contextual Analysis
        context = data.get("contextualAnalysis", {})
        if isinstance(context, dict):
            md.append("## Contextual Analysis")
            md.append("")

            usage = context.get("usageContexts", {})
            if isinstance(usage, dict):
                md.append("### Usage Contexts")
                md.append("")
                md.append(f"**Legitimate Use**: {usage.get('legitimateUse', 'None identified')}")
                md.append("")
                md.append(f"**Malicious Use**: {usage.get('maliciousUse', 'Unknown')}")
                md.append("")
                md.append(
                    f"**Dual-Use Considerations**: {usage.get('dualUseConsiderations', 'None')}"
                )
                md.append("")

            trends = context.get("trendAnalysis", {})
            if isinstance(trends, dict):
                md.append("### Trend Analysis")
                md.append("")
                md.append(f"**Industry Impact**: {trends.get('industryImpact', 'Unknown')}")
                md.append("")
                md.append(f"**Future Outlook**: {trends.get('futureOutlook', 'Unknown')}")
                md.append("")
                md.append(f"**Adoption Trend**: {trends.get('adoptionTrend', 'Unknown')}")
                md.append("")

        # Operational Guidance
        operations = data.get("operationalGuidance", {})
        if isinstance(operations, dict):
            md.append("## Operational Guidance")
            md.append("")

            criteria = operations.get("validationCriteria", [])
            if criteria and isinstance(criteria, list):
                md.append("### Validation Criteria")
                md.append("")
                for criterion in criteria:
                    md.append(f"- {criterion}")
                md.append("")

        # Metadata table
        md.append("## Profile Metadata")
        md.append("")
        md.append("| Field | Value |")
        md.append("|-------|-------|")
        md.append(f"| **Tool Name** | {core.get('name', 'Unknown')} |")
        md.append(f"| **Version** | {core.get('version', 'Unknown')} |")
        md.append(f"| **Category** | {core.get('category', 'Unknown')} |")
        md.append(f"| **Profile ID** | {core.get('profileId', 'Unknown')} |")
        md.append(f"| **Profile Author** | {core.get('profileAuthor', 'Unknown')} |")
        md.append(f"| **Created Date** | {core.get('createdDate', 'Unknown')} |")
        md.append(f"| **Last Updated** | {core.get('lastUpdated', 'Unknown')} |")
        md.append(f"| **Profile Version** | {core.get('profileVersion', 'Unknown')} |")
        md.append("")

        if isinstance(evidence, Mapping):
            md.append(
                f"**Evidence Contract**: Schema {evidence.get('schemaVersion', 'unrecorded')}"
            )
            md.append("")

        if research_method and isinstance(plan, dict):
            md.append(f"**{research_method.title}** · {plan.get('depth', 'unspecified')} depth")
            md.append("")
            md.extend(f"- {question}" for question in research_method.questions)
            md.append("")
            md.append(
                f"{plan.get('attempts')} of {plan.get('captureLimit')} capture attempts, "
                f"including {plan.get('followUpAttempts')} follow-ups. "
                f"{plan.get('operationalSources')} operational sources across "
                f"{plan.get('distinctHosts')} hosts, {plan.get('citedSources')} cited."
            )
            md.append("")
            if plan.get("remainingGaps"):
                md.append("**Source coverage gaps**")
                md.extend(f"- {gap}" for gap in plan["remainingGaps"])
                md.append("")

        evidence_gaps = summarize_evidence_gaps(data)
        if evidence_gaps:
            md.append("## Evidence Coverage and Gaps")
            md.append("")
            for gap in evidence_gaps:
                md.append(f"- {gap}")
            md.append("")

        # Web Search Sources
        logger.debug("Starting web search sources section...")
        web_sources = data.get("webSearchSources", {})
        if isinstance(web_sources, dict):
            md.append("## Web Search Sources & Research Methodology")
            md.append("")

            # Search Strategy
            strategy = web_sources.get("searchStrategy", "")
            if strategy:
                md.append(f"**Search Strategy**: {strategy}")
                md.append("")

            # Search Queries Used
            queries = web_sources.get("searchQueriesUsed", [])
            if queries and isinstance(queries, list):
                md.append("### Search Queries Used")
                md.append("")
                for query in queries:
                    md.append(f"- `{query}`")
                md.append("")

            # Primary Sources
            primary_sources = web_sources.get("primarySources", [])
            if primary_sources and isinstance(primary_sources, list):
                md.append("### Primary Sources")
                md.append("")
                for source in primary_sources:
                    if isinstance(source, dict):
                        title = source.get("title", "Unknown Source")
                        url = source.get("url", "")
                        domain = source.get("domain", "Unknown Domain")
                        relevance = source.get("relevanceScore", "Unknown")
                        content_type = source.get("contentType", "Unknown")
                        findings = _source_text(source.get("keyFindings", "No findings listed"))
                        access_date = source.get("accessDate", "Unknown")

                        md.append(f"**{title}**")
                        if url:
                            md.append(f"- **URL**: {markdown_url_link(url)}")
                        md.append(f"- **Domain**: {domain}")
                        md.append(f"- **Content Type**: {content_type}")
                        md.append(f"- **Relevance**: {relevance}")
                        md.append(f"- **Access Date**: {access_date}")
                        md.append(f"- **Key Findings**: {findings}")
                        md.append("")

            if isinstance(evidence, Mapping):
                source_observations = evidence.get("sourceObservations")
                excluded = [
                    source
                    for source in source_observations or []
                    if isinstance(source, Mapping) and source.get("purpose") != "operational"
                ]
                if excluded:
                    md.append("### Sources Not Used as Operational Evidence")
                    md.append("")
                    for source in excluded:
                        title = source.get("title") or source.get("domain") or "Unknown source"
                        url = source.get("url") or ""
                        purpose = str(source.get("purpose") or "unknown").replace("_", " ")
                        md.append(f"**{title}**")
                        if url:
                            md.append(f"- **URL**: {markdown_url_link(url)}")
                        md.append(f"- **Disposition**: {purpose.title()}")
                        md.append(f"- **Reason**: {source.get('reason') or 'Not recorded'}")
                        md.append("")

            # Data Quality Assessment
            freshness = web_sources.get("dataFreshness", "")
            reliability = web_sources.get("sourceReliability", "")
            if freshness or reliability:
                md.append("### Data Quality Assessment")
                md.append("")
                if freshness:
                    md.append(f"**Data Freshness**: {freshness}")
                if reliability:
                    md.append(f"**Source Reliability**: {reliability}")
                md.append("")

        # References and Intelligence Sharing
        references = data.get("referencesAndIntelligenceSharing", {})
        if isinstance(references, dict):
            md.append("## References and Intelligence Sharing")
            md.append("")

            mitre = references.get("mitreAttackMapping", "")
            if mitre:
                md.append(f"**MITRE ATT&CK Mapping**: {mitre}")
                md.append("")

            cves = references.get("cveReferences", "")
            if cves:
                md.append(f"**CVE References**: {cves}")
                md.append("")

            sources = references.get("sources", [])
            if sources and isinstance(sources, list):
                md.append("### Sources")
                md.append("")
                for source in sources:
                    if isinstance(source, dict):
                        title = source.get("title", "Unknown Source")
                        url = source.get("url", "")
                        date = source.get("date", "")
                        relevance = source.get("relevanceScore", "")

                        if url:
                            md.append(
                                f"- [{title}]({markdown_link_target(url)}) - {date} (Relevance: {relevance})"
                            )
                        else:
                            md.append(f"- {title} - {date} (Relevance: {relevance})")
                md.append("")

        if isinstance(operations, dict):
            resources = operations.get("communityResources", [])
            if resources and isinstance(resources, list):
                md.append("### Community Resources")
                md.append("")
                for resource in resources:
                    if isinstance(resource, dict):
                        name = resource.get("name", "Unknown Resource")
                        url = resource.get("url", "")
                        resource_type = resource.get("resourceType", "Unknown")
                        focus = _source_text(resource.get("focus", ""))

                        if url:
                            md.append(
                                f"- **{name}** ({resource_type}) - {markdown_url_link(url)} - {focus}"
                            )
                        else:
                            md.append(f"- **{name}** ({resource_type}) - {focus}")
                md.append("")

        # Quality Assessment Section
        if "_quality_assessment" in data:
            quality = data["_quality_assessment"]
            md.extend(render_quality_assessment(quality).splitlines())
            md.append("")

        # NEW: Comprehensive Web Search Sources Section
        logger.debug("Starting comprehensive sources section...")
        comprehensive_sources = data.get("comprehensiveWebSearchSources", {})
        if isinstance(comprehensive_sources, dict) and comprehensive_sources.get("enabled", False):
            sources_analysis = comprehensive_sources.get("comprehensiveSourceAnalysis", {})

            md.append("## Comprehensive Web Search Sources Analysis")
            md.append("")

            # Overview
            overview = sources_analysis.get("overview", {})
            if overview:
                md.append("### Research Overview")
                md.append("")
                md.append(
                    f"**Description**: {overview.get('description', 'No description available')}"
                )
                md.append("")
                md.append(
                    f"**Methodology**: {overview.get('methodology', 'Standard web search methodology')}"
                )
                md.append("")
                md.append(f"**Time Range**: {overview.get('timeRange', 'Unknown')}")
                md.append("")
                md.append(
                    f"**Quality Assessment**: {overview.get('qualityAssessment', 'Not assessed')}"
                )
                md.append("")

            # Statistics
            stats = sources_analysis.get("statistics", {})
            if stats:
                md.append("### Source Statistics")
                md.append("")
                md.append("| Metric | Value |")
                md.append("|--------|-------|")
                md.append(f"| **Total Unique Sources** | {stats.get('totalSources', 0)} |")
                md.append(f"| **Unique Domains** | {stats.get('uniqueDomains', 0)} |")

                timeline_coverage = stats.get("timelineCoverage", {})
                if timeline_coverage:
                    md.append(f"| **Years Spanned** | {timeline_coverage.get('yearsSpanned', 0)} |")

                # Top domains
                top_domains = stats.get("topDomains", [])
                if top_domains:
                    domain_list = ", ".join(
                        [f"{d['domain']} ({d['count']})" for d in top_domains[:5]]
                    )
                    md.append(f"| **Top Domains** | {domain_list} |")

                md.append("")

            # Content type breakdown
            content_type_breakdown = stats.get("contentTypeBreakdown", {})
            if content_type_breakdown:
                md.append("### Sources by Content Type")
                md.append("")
                for content_type, count in sorted(
                    content_type_breakdown.items(), key=lambda x: x[1], reverse=True
                ):
                    md.append(f"- **{content_type}**: {count} sources")
                md.append("")

            # Chronological timeline (most recent years first)
            chronological_timeline = sources_analysis.get("chronologicalTimeline", {})
            if chronological_timeline:
                md.append("### Chronological Timeline")
                md.append("")
                for year, sources in sorted(chronological_timeline.items(), reverse=True):
                    if year != "unknown" and sources:
                        md.append(f"#### {year} ({len(sources)} sources)")
                        md.append("")
                        for source in sources[:10]:  # Limit to top 10 per year
                            title = source.get("title", "Unknown Title")
                            url = source.get("url", "")
                            domain = source.get("domain", "unknown")
                            pub_date = source.get("publishedDate", "unknown")
                            content_type = source.get("contentType", "Unknown")

                            if url:
                                md.append(
                                    f"- **[{title}]({markdown_link_target(url)})** ({domain}) - *{content_type}* - {pub_date}"
                                )
                            else:
                                md.append(
                                    f"- **{title}** ({domain}) - *{content_type}* - {pub_date}"
                                )

                        if len(sources) > 10:
                            md.append(f"- ... and {len(sources) - 10} more sources from {year}")
                        md.append("")

                # Handle unknown date sources
                if "unknown" in chronological_timeline and chronological_timeline["unknown"]:
                    unknown_sources = chronological_timeline["unknown"]
                    md.append(f"#### Undated Sources ({len(unknown_sources)} sources)")
                    md.append("")
                    for source in unknown_sources[:5]:  # Limit to top 5 undated
                        title = source.get("title", "Unknown Title")
                        url = source.get("url", "")
                        domain = source.get("domain", "unknown")
                        content_type = source.get("contentType", "Unknown")

                        if url:
                            md.append(
                                f"- **[{title}]({markdown_link_target(url)})** ({domain}) - *{content_type}*"
                            )
                        else:
                            md.append(f"- **{title}** ({domain}) - *{content_type}*")

                    if len(unknown_sources) > 5:
                        md.append(f"- ... and {len(unknown_sources) - 5} more undated sources")
                    md.append("")

            # Research notes
            research_notes = sources_analysis.get("researchNotes", {})
            if research_notes:
                md.append("### Research Notes")
                md.append("")
                for key, value in research_notes.items():
                    formatted_key = key.replace("_", " ").title()
                    md.append(f"**{formatted_key}**: {value}")
                    md.append("")

            # Metadata
            generated_at = comprehensive_sources.get("generatedAt", "Unknown")
            capture_method = comprehensive_sources.get("captureMethod", "Unknown")
            md.append("### Source Collection Metadata")
            md.append("")
            md.append(f"**Generated At**: {generated_at}")
            md.append("")
            md.append(f"**Collection Method**: {capture_method}")
            md.append("")

        logger.debug("Completed all sections successfully")
        return "\n".join(md)

    except Exception as e:
        logger.exception("Markdown generation failed: %s", e)
        return (
            "# Error in Markdown Generation\n\n"
            "The report could not be rendered. Please retry generation."
        )
