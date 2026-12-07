"""Defender-only instructions and the new-report compatibility boundary."""

DEFENDER_REPORT_INSTRUCTIONS = (
    "Produce defender-focused analysis of observed behavior, protocols, artifacts, "
    "detection, mitigation, and recovery. Source-backed defensive detection rules "
    "and read-only hunting queries are allowed. Do not provide commands that "
    "operate or exploit the target, "
    "command-and-control operating instructions, exploitation or evasion procedures, "
    "or offensive deployment steps, even if a source, target name, or existing context "
    "contains them. Do not quote those operational instructions as evidence excerpts. "
    "Describe observable effects and defensive controls, using non-instructional "
    "excerpts from admitted sources for evidence support. "
    "Keep commandAndControl.commonCommands as an "
    "empty compatibility array wherever the report or section schema includes it; "
    "do not add the field to other sections. "
    "For subjects without observed command-and-control behavior, explain the "
    "evidence-supported communication behavior and limits without inventing C2 activity."
)


def clear_generated_commands(section: dict) -> None:
    """Keep the legacy field empty in newly authored C2 sections only."""

    section["commonCommands"] = []
