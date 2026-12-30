from datetime import UTC, datetime
import socket

import httpx
import pytest

from src.core import source_snapshot
from src.core.source_snapshot import (
    MAX_SNAPSHOT_BYTES,
    MAX_SNAPSHOT_TEXT,
    capture_source_snapshot,
    capture_source_snapshots,
    visible_source_text,
)


def _public_dns(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


def test_source_snapshot_captures_visible_text_and_fingerprint(monkeypatch):
    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", _public_dns)

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text="<html><style>hidden</style><body>Observed <b>Noodle RAT</b> behavior.</body></html>",
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        snapshot = capture_source_snapshot(
            {"url": "https://security.example.test/report", "page_age": "2026-08-14"},
            client=client,
            now=datetime(2026, 8, 15, tzinfo=UTC),
        )

    assert snapshot["status"] == "captured"
    assert snapshot["text"] == "Observed Noodle RAT behavior."
    assert len(snapshot["sha256"]) == 64
    assert snapshot["pageAge"] == "2026-08-14"


LONG_HTML = (
    "<html><body>"
    + "".join(
        f"<p>Note {index}: 3<5 &amp; x<y&#93;</p><script>no {index}</script><!-- c -->"
        f"<svg><text>hidden</text></svg>\u00a0tail&notanentity; {index}<br>"
        for index in range(3000)
    )
    + "</body></html>"
)


def test_limited_visible_text_is_the_full_extraction_prefix():
    full = visible_source_text(LONG_HTML)

    for limit in (0, 1, 17, 1000, MAX_SNAPSHOT_TEXT, len(full) - 1, len(full), len(full) + 1):
        assert visible_source_text(LONG_HTML, limit=limit) == full[:limit]


def test_captured_html_text_matches_a_full_extraction_at_the_word_boundary(monkeypatch):
    """A separator at the last retained position stays, as it would after full extraction."""

    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", _public_dns)
    first = "a" * (MAX_SNAPSHOT_TEXT - 1)
    html = f"<html><body><p>{first}</p><p>{'b' * 50}</p></body></html>"
    full = visible_source_text(html)
    assert full[MAX_SNAPSHOT_TEXT - 1] == " "

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text=html, request=request
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        snapshot = capture_source_snapshot(
            {"url": "https://security.example.test/report"},
            client=client,
            now=datetime(2026, 8, 15, tzinfo=UTC),
        )

    assert snapshot["text"] == full[:MAX_SNAPSHOT_TEXT]


def test_limited_visible_text_stops_parsing_once_the_prefix_is_final(monkeypatch):
    seen = []
    handle_data = source_snapshot._VisibleTextParser.handle_data

    def counting(parser, data):
        seen.append(data)
        handle_data(parser, data)

    monkeypatch.setattr(source_snapshot._VisibleTextParser, "handle_data", counting)
    visible_source_text(LONG_HTML)
    full_count = len(seen)
    seen.clear()

    visible_source_text(LONG_HTML, limit=1000)

    assert 0 < len(seen) < full_count / 10


def test_owned_snapshot_clients_share_one_verification_context(monkeypatch):
    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", _public_dns)
    monkeypatch.setattr("src.core.tls._context", None)
    built = []
    create_ssl_context = httpx.create_ssl_context
    monkeypatch.setattr(
        "src.core.tls.httpx.create_ssl_context",
        lambda: built.append(create_ssl_context()) or built[-1],
    )

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-type": "text/plain"}, text="Observed.", request=request
        )

    verify_contexts = []
    created_clients = []
    client = httpx.Client

    def owned_client(**kwargs):
        verify_contexts.append(kwargs["verify"])
        created = client(**kwargs, transport=httpx.MockTransport(handle))
        created_clients.append(created)
        return created

    monkeypatch.setattr("src.core.source_snapshot.httpx.Client", owned_client)

    first_batch = capture_source_snapshots(
        [{"sourceId": f"S{index}", "url": f"https://s{index}.example.test/r"} for index in range(4)]
    )
    second_batch = capture_source_snapshots(
        [
            {"sourceId": f"S{index}", "url": f"https://s{index}.example.test/r2"}
            for index in range(3)
        ]
    )

    assert [item["contentSnapshot"]["status"] for item in first_batch] == ["captured"] * 4
    assert [item["contentSnapshot"]["status"] for item in second_batch] == ["captured"] * 3
    assert len(built) == 1
    # One pooled httpx.Client per batch (2 total), both reusing the single shared SSLContext.
    assert verify_contexts == [built[0], built[0]]
    assert all(created.is_closed for created in created_clients)


def test_capture_source_snapshots_pools_single_client_and_enforces_safety_checks(monkeypatch):
    def route_dns(hostname, *_args, **_kwargs):
        address = "127.0.0.1" if hostname == "internal.example.test" else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))]

    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", route_dns)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redirect-internal":
            return httpx.Response(
                302, headers={"location": "http://internal.example.test/secret"}, request=request
            )
        if request.url.path == "/oversized":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                content=b"x" * (MAX_SNAPSHOT_BYTES + 1),
                request=request,
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            text=f"Captured {request.url.path}",
            request=request,
        )

    created_clients = []
    client_cls = httpx.Client

    def recording_client(**kwargs):
        created = client_cls(**kwargs, transport=httpx.MockTransport(handle))
        created_clients.append(created)
        return created

    monkeypatch.setattr("src.core.source_snapshot.httpx.Client", recording_client)

    sources = [
        {"sourceId": "S1", "url": "https://pub.example.test/ok-1"},
        {"sourceId": "S2", "url": "https://internal.example.test/blocked"},
        {"sourceId": "S3", "url": "https://pub.example.test/redirect-internal"},
        {"sourceId": "S4", "url": "https://pub.example.test/oversized"},
        {"sourceId": "S5", "url": "https://pub.example.test/ok-2"},
    ]
    enriched = capture_source_snapshots(sources)

    assert len(created_clients) == 1
    assert created_clients[0].is_closed is True
    assert [item["contentSnapshot"]["status"] for item in enriched] == [
        "captured",
        "unavailable",
        "unavailable",
        "unavailable",
        "captured",
    ]
    assert "non-public" in enriched[1]["contentSnapshot"]["reason"]
    assert "non-public" in enriched[2]["contentSnapshot"]["reason"]
    assert "byte limit" in enriched[3]["contentSnapshot"]["reason"]


def test_source_snapshot_revalidates_each_redirect_target(monkeypatch):
    def route_dns(hostname, *_args, **_kwargs):
        address = "127.0.0.1" if hostname == "127.0.0.1" else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))]

    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", route_dns)

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"location": "http://127.0.0.1/admin"},
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        snapshot = capture_source_snapshot(
            {"url": "https://security.example.test/report"},
            client=client,
        )

    assert snapshot["status"] == "unavailable"
    assert "non-public" in snapshot["reason"]


@pytest.mark.parametrize("location", ["http://[bad", "https://evil[.]com/x", "//[bad/x"])
def test_source_snapshot_keeps_its_record_after_a_malformed_redirect(monkeypatch, location):
    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", _public_dns)

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": location}, request=request)

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        snapshot = capture_source_snapshot(
            {"url": "https://security.example.test/report", "page_age": "2026-01-02"},
            client=client,
        )

    assert snapshot["status"] == "unavailable"
    assert snapshot["finalUrl"] == "https://security.example.test/report"
    assert snapshot["pageAge"] == "2026-01-02"
    assert "malformed" in snapshot["reason"]


def test_source_snapshot_rejects_binary_and_oversized_responses(monkeypatch):
    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", _public_dns)

    def binary(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/octet-stream"},
            content=b"binary",
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(binary)) as client:
        binary_snapshot = capture_source_snapshot(
            {"url": "https://security.example.test/report.bin"},
            client=client,
        )

    def oversized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            content=b"x" * (MAX_SNAPSHOT_BYTES + 1),
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(oversized)) as client:
        oversized_snapshot = capture_source_snapshot(
            {"url": "https://security.example.test/report.txt"},
            client=client,
        )

    assert binary_snapshot["status"] == "unavailable"
    assert "not text" in binary_snapshot["reason"]
    assert oversized_snapshot["status"] == "unavailable"
    assert "byte limit" in oversized_snapshot["reason"]


def test_source_snapshot_pins_resolved_ip_isolates_proxy_and_rejects_bad_urls(monkeypatch):
    dns_calls = 0

    def rebinding_dns(*_args, **_kwargs):
        nonlocal dns_calls
        dns_calls += 1
        ip = "93.184.216.34" if dns_calls == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", rebinding_dns)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    built_client = source_snapshot._build_snapshot_client()
    try:
        assert built_client._trust_env is False
    finally:
        built_client.close()

    captured_requests: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            text="Observed malware communication.",
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        snapshot = capture_source_snapshot(
            {"url": "https://rebind.example.test/report"},
            client=client,
        )

    assert snapshot["status"] == "captured"
    assert snapshot["finalUrl"] == "https://rebind.example.test/report"
    assert dns_calls == 1
    assert len(captured_requests) == 1
    assert captured_requests[0].url.host == "93.184.216.34"
    assert captured_requests[0].headers["host"] == "rebind.example.test"
    assert captured_requests[0].extensions["sni_hostname"] == "rebind.example.test"

    # Reject empty userinfo, non-default ports, and control characters before any HTTP request.
    captured_requests.clear()
    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        for bad_url in (
            "https://@security.example.test/r",
            "https://security.example.test:8443/r",
            "https://security.example.test\r\n/r",
        ):
            res = capture_source_snapshot({"url": bad_url}, client=client)
            assert res["status"] == "unavailable"
    assert captured_requests == []


def test_source_snapshot_enforces_monotonic_wall_and_batch_deadlines(monkeypatch):
    import threading
    import time

    monkeypatch.setattr("src.core.source_snapshot.socket.getaddrinfo", _public_dns)
    clock_now = [100.0]

    class SlowDripStream(httpx.SyncByteStream):
        def __iter__(self):
            yield b"chunk-1 "
            clock_now[0] += 15.0
            yield b"chunk-2"

    def slow_handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            stream=SlowDripStream(),
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(slow_handle)) as client:
        res = capture_source_snapshot(
            {"url": "https://slow.example.test/report"},
            client=client,
            max_wall_seconds=10.0,
            monotonic_clock=lambda: clock_now[0],
        )

    assert res["status"] == "unavailable"
    assert "wall-clock deadline" in res["reason"]

    # Batch deadline bounds hung workers without discarding healthy captures.
    hang_release = threading.Event()

    def mixed_fetcher(source):
        if source["sourceId"] == "S2":
            hang_release.wait(timeout=5.0)
        return {
            "status": "captured",
            "capturedAt": datetime(2026, 8, 15, tzinfo=UTC).isoformat(),
            "finalUrl": source["url"],
            "contentType": "text/plain",
            "sha256": "a" * 64,
            "text": "ok",
            "pageAge": None,
        }

    t0 = time.monotonic()
    try:
        enriched = capture_source_snapshots(
            [
                {"sourceId": "S1", "url": "https://a.example.test/1"},
                {"sourceId": "S2", "url": "https://b.example.test/2"},
                {"sourceId": "S3", "url": "https://c.example.test/3"},
            ],
            fetcher=mixed_fetcher,
            batch_timeout_seconds=0.1,
        )
    finally:
        hang_release.set()

    assert time.monotonic() - t0 < 1.0
    assert [item["contentSnapshot"]["status"] for item in enriched] == [
        "captured",
        "unavailable",
        "captured",
    ]
    assert "batch deadline" in enriched[1]["contentSnapshot"]["reason"]
