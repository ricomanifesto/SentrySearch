"""Offline checks for the deployment entrypoints and scheduled database probe."""

import http.client
import logging
from pathlib import Path
import re
import runpy
import signal
import textwrap
import time
from unittest.mock import Mock

import pytest
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
HEALTHY = b'{"status":"healthy","database":"connected"}'


@pytest.fixture
def keepalive(monkeypatch, tmp_path):
    workflow = (ROOT / ".github/workflows/keepalive.yml").read_text()
    assert "shell: python" in workflow
    script = tmp_path / "probe.py"
    script.write_text(textwrap.dedent(workflow.split("run: |\n", 1)[1]))
    monkeypatch.setenv("BACKEND_URL", "https://backend.test:8443/prefix/v1/")
    connect = Mock()
    sleep = Mock()
    monkeypatch.setattr(http.client, "HTTPSConnection", connect)
    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(signal, "signal", Mock())
    monkeypatch.setattr(signal, "alarm", Mock())
    return script, connect, sleep


def test_keepalive_retries_connection_errors_and_respects_base_path(keepalive):
    script, connect, sleep = keepalive
    response = Mock(status=200)
    response.read.return_value = HEALTHY
    client = connect.return_value
    client.getresponse.side_effect = [TimeoutError(), response]
    runpy.run_path(str(script))
    assert connect.call_count == 2
    connect.assert_called_with("backend.test", 8443, timeout=60)
    client.request.assert_called_with("GET", "/prefix/v1/api/health")
    assert client.close.call_count == 2
    sleep.assert_called_once_with(30)


@pytest.mark.parametrize(
    "status,body",
    [
        (200, b'{"status":"degraded","database":"disconnected"}'),
        (200, b'{"status":"healthy","database":"disconnected"}'),
        (200, b'{"status":"degraded","database":"connected"}'),
        (200, b'{"status":"healthy"}'),
        (200, b"[]"),
        (200, b"private upstream error"),
        pytest.param(200, HEALTHY + b" " * 65536, id="oversized"),
        (302, HEALTHY),
        (503, HEALTHY),
    ],
)
def test_keepalive_fails_closed_without_logging_bodies(keepalive, capsys, status, body):
    script, connect, sleep = keepalive
    response = Mock(status=status)
    response.read.return_value = body
    connect.return_value.getresponse.return_value = response
    with pytest.raises(SystemExit) as error:
        runpy.run_path(str(script))
    assert error.value.code == 1
    assert connect.call_count == 5
    assert sleep.call_count == 4
    if status == 200:
        assert 0 < response.read.call_args.args[0] <= 65537
    captured = capsys.readouterr()
    assert body.decode() not in captured.out + captured.err


def test_keepalive_refuses_plain_http_before_connecting(keepalive, monkeypatch):
    script, connect, _ = keepalive
    monkeypatch.setenv("BACKEND_URL", "http://backend.test")
    with pytest.raises(SystemExit) as error:
        runpy.run_path(str(script))
    assert error.value.code == 1
    connect.assert_not_called()


def test_tini_selection_only_uses_checksum_pinned_local_assets():
    dockerfile = (ROOT / "container/Dockerfile").read_text().replace("\\\n", " ")
    assert "FROM scratch AS init\n" in dockerfile
    assert not re.search(r"^FROM .*TARGETARCH", dockerfile, flags=re.MULTILINE)
    init = dockerfile.split("FROM scratch AS init\n", 1)[1].split("\nFROM ", 1)[0]
    assets = re.findall(r"ADD --checksum=sha256:[0-9a-f]{64}\s+\S+/tini-static-(\w+) (\S+)", init)
    assert sorted(assets) == [("amd64", "/tini-amd64"), ("arm64", "/tini-arm64")]
    runtime = dockerfile.rsplit("\nFROM ", 1)[1]
    assert "ARG TARGETARCH\n" in runtime
    assert 'case "$TARGETARCH" in amd64|arm64) ;; *) exit 1 ;; esac' in runtime
    assert "COPY --from=init --chmod=0755 /tini-${TARGETARCH} /usr/local/bin/tini" in runtime


def test_launcher_logs_urls_for_the_selected_port(monkeypatch, caplog):
    serve = Mock()
    monkeypatch.setattr(uvicorn, "run", serve)
    monkeypatch.setenv("PORT", "9102")
    with caplog.at_level(logging.INFO):
        runpy.run_path(str(ROOT / "run_api.py"), run_name="__main__")
    assert serve.call_args.kwargs["port"] == 9102
    assert "http://localhost:9102/api/docs" in caplog.text
    assert "http://localhost:9102/api/health" in caplog.text
