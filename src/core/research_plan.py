"""Application-owned research questions, depth and presentation priorities."""

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict

Methodology = Literal[
    "threat_profile", "dfir", "detection_coverage", "actor_dossier", "technology_risk"
]
Depth = Literal["brief", "standard", "deep"]


@dataclass(frozen=True)
class Method:
    title: str
    questions: tuple[str, str, str]
    # Topical cues for follow-up selection in the same order as the questions.
    signals: tuple[str, str, str]
    synthesis: str
    priority: tuple[str, ...]


METHODS: dict[Methodology, Method] = {
    "threat_profile": Method(
        "Threat profile",
        (
            "What observed behavior distinguishes this target from similar software?",
            "Which artifacts, detections and mitigations have direct support?",
            "Which campaigns and sectors are documented, and when?",
        ),
        (
            "protocol protocols http https dns tcp port persistence callbacks processes encryption",
            "artifacts artifact forensic indicators sigma yara registry telemetry containment mitigation",
            "campaign campaigns attribution sectors victims targeting exploitation intrusion",
        ),
        "Lead with behavior, impact and the strongest actionable evidence.",
        (),
    ),
    "dfir": Method(
        "DFIR investigation",
        (
            "Which host and network artifacts establish an incident timeline?",
            "Which logs, memory and file artifacts should responders preserve and correlate?",
            "Which dated incident reports distinguish confirmed impact from hypotheses?",
        ),
        (
            "timeline timestamp timestamps triage registry filesystem traffic beacon",
            "preservation preserve memory logs log disk file registry artifact artifacts",
            "incident breach impacted impact compromised confirmed recovery",
        ),
        "Organize forensicArtifacts by collection priority. Preserve time boundaries and separate collection guidance from confirmed observations in responseActions.",
        ("Forensic Artifacts", "Mitigation and Response", "Detection and Mitigation"),
    ),
    "detection_coverage": Method(
        "Detection coverage",
        (
            "Which observed behaviors leave measurable telemetry?",
            "Which published detections cover them, with what data requirements and false positives?",
            "Where do incident reports expose blind spots or obsolete indicators?",
        ),
        (
            "telemetry process processes traffic logs audit events sysmon",
            "detections sigma yara siem rules queries positives tuning",
            "blind gaps gap missed limitations obsolete expired stale",
        ),
        "Pair behavioralIndicators with supported telemetry and detectionMethods. Explain blind spots and false positives without implying deployment or test results.",
        ("Detection and Mitigation", "Forensic Artifacts", "Mitigation and Response"),
    ),
    "actor_dossier": Method(
        "Actor dossier",
        (
            "Which observed behaviors are distinctive and which are shared across groups?",
            "Which incident artifacts and defensive controls recur across campaigns?",
            "Which aliases, victims and dated campaigns support or weaken attribution?",
        ),
        (
            "tooling shared distinctive techniques tactics behaviors persistence",
            "artifacts controls indicators mitigation containment detection",
            "attribution aliases alias victims campaigns attributed confidence",
        ),
        "Lead threatIntelligence with campaign chronology, victim scope and attribution confidence. Separate disputed aliases and shared tooling from identity evidence.",
        ("Threat Intelligence", "Forensic Artifacts", "Detection and Mitigation"),
    ),
    "technology_risk": Method(
        "Technology risk assessment",
        (
            "Which affected versions and configurations are confirmed in vendor guidance?",
            "Which exposure checks, vendor fixes and compensating controls are supported?",
            "What documented incidents change remediation urgency for asset owners?",
        ),
        (
            "configuration configurations versions version releases builds",
            "patch patches patched fixes controls remediation workarounds workaround",
            "incident incidents exploitation exploited impact urgency compromise",
        ),
        "Prioritize responseActions by affected version and vendor advice. Separate observed abuse from possible exposure and describe residual risk without assuming local impact.",
        ("Mitigation and Response", "Threat Intelligence", "Technical Details"),
    ),
}

DEPTH_GUIDANCE: dict[Depth, str] = {
    "brief": "Focus on the strongest current primary evidence. Keep each narrative to one or two sentences and prioritize the immediate decision.",
    "standard": "Balance recent primary evidence with historical technical context. Explain the scope, key findings and defensive implications.",
    "deep": "Seek independent corroboration and conflicting accounts for each question. Compare dates, scope and source dependencies, explain any disagreement, and name unresolved gaps. Copies are not independent confirmation.",
}


class ResearchOptions(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    methodology: Methodology = "threat_profile"
    depth: Depth = "standard"

    @property
    def method(self) -> Method:
        return METHODS[self.methodology]

    @property
    def capture_limit(self) -> int:
        return 6 if self.depth == "brief" else 12

    @property
    def guidance(self) -> str:
        return DEPTH_GUIDANCE[self.depth]


DEFAULT_RESEARCH = ResearchOptions()
