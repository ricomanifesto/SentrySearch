"""Offline guards for report inputs, local artifacts and storage cleanup."""

import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock

import pytest

from src.core.threat_profile_generator import ThreatProfileGenerator, synthesis_prompt
from src.core.section_validator import SectionValidator
from src.domain.execution import GenerationLease, GenerationLeaseLost
from src.storage.report_service import ReportStorageService


def test_research_target_is_serialized_data_under_a_trusted_boundary(monkeypatch):
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    requests = []
    target = 'Example "Demo"\nEdition'

    def request(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text="Ordinary evidence")],
            web_search_sources=[{"url": "https://example.test/report"}],
            usage=SimpleNamespace(),
        )

    monkeypatch.setattr(generator, "_request_model", request)
    generator._research_evidence(target)
    assert len(requests) == 3
    for request in requests:
        assert "literal data" in request["system"]
        content = request["messages"][0]["content"]
        assert f"tool_name: {json.dumps(target)}" in content
        assert target not in content


def test_synthesis_template_encodes_target_as_json_data():
    target = 'Example "Demo"\nEdition'
    prompt = synthesis_prompt(
        target, research_text="Ordinary evidence", source_catalog="[]", withheld_source_count=0
    )
    start = prompt.index("following JSON format:\n\n") + len("following JSON format:\n\n")
    end = prompt.index("\n\nCRITICAL INSTRUCTIONS FOR OUTPUT:")
    skeleton = json.loads(prompt[start:end])
    assert skeleton["coreMetadata"]["name"] == target
    assert f"tool_name: {json.dumps(target)}" in prompt


@pytest.mark.parametrize("mode", ["web_search", "attested_evidence"])
def test_section_enhancement_keeps_target_data_under_the_same_boundary(monkeypatch, mode):
    validator = SectionValidator(client=SimpleNamespace())
    requests = []
    target = 'Example "Demo"\nEdition'

    def request(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(parsed=None, content=[])

    monkeypatch.setattr(validator, "_request_model", request)
    if mode == "web_search":
        validator._enhance_section_with_web_search("technicalDetails", {}, target)
    else:
        validator._enhance_section_from_attested_evidence(
            "technicalDetails", {}, target, "Ordinary evidence"
        )
    assert len(requests) == 1
    assert "literal data" in requests[0]["system"]
    prompt = requests[0]["messages"][0]["content"]
    assert f"tool_name: {json.dumps(target)}" in prompt
    assert target not in prompt


@pytest.mark.parametrize("name", ["Example / Edition", "..."])
def test_default_artifact_name_stays_in_output_directory(monkeypatch, tmp_path, name):
    monkeypatch.chdir(tmp_path)
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    data = {"coreMetadata": {"name": name}}
    filename = generator.save_to_file(data)
    assert Path(filename).name == filename
    assert Path(filename).resolve().parent == tmp_path.resolve()
    assert json.loads(Path(filename).read_text()) == data


def test_default_artifact_name_does_not_follow_an_existing_symlink(monkeypatch, tmp_path):
    output = tmp_path / "output"
    output.mkdir()
    other = tmp_path / "other.json"
    other.write_text("original")
    (output / "example_threat_intel.json").symlink_to(other)
    monkeypatch.chdir(output)
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    with pytest.raises(ValueError, match="output directory"):
        generator.save_to_file({"coreMetadata": {"name": "Example"}})
    assert other.read_text() == "original"


def test_existing_report_intent_rejects_a_different_run_before_generation(monkeypatch):
    session = Mock()
    dispatch = SimpleNamespace(
        state="submitted",
        runtime_run_id="11111111-1111-1111-1111-111111111111",
        lease_version=1,
        lease_owner="worker",
    )

    @contextmanager
    def get_session():
        yield session

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_session=get_session))
    monkeypatch.setattr(service, "_locked_report", lambda *_: SimpleNamespace(status="generating"))
    monkeypatch.setattr(service, "_locked_dispatch", lambda *_: dispatch)
    with pytest.raises(GenerationLeaseLost, match="does not match"):
        service.begin_runtime_attempt(
            "example", GenerationLease("22222222-2222-2222-2222-222222222222", "worker", 2)
        )
    session.commit.assert_not_called()
    assert dispatch.lease_version == 1
