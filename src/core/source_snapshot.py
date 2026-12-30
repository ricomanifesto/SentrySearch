"""Bounded source capture for deterministic evidence-intent and support checks."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from html.parser import HTMLParser
import http.cookiejar
import ipaddress
import re
import socket
import time
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urljoin

import httpx

from src.core.evidence_admissibility import is_public_unicast_ip
from src.core.evidence_limits import MAX_SNAPSHOT_TEXT
from src.core.source_ledger import has_heading_qualifier, introduces_qualified_section
from src.core.tls import default_verify_context

MAX_SNAPSHOT_SOURCES = 12
MAX_SNAPSHOT_BYTES = 1_048_576
MAX_REDIRECTS = 3
SNAPSHOT_WORKERS = 6
MAX_SNAPSHOT_WALL_SECONDS = 10.0
MAX_SNAPSHOT_BATCH_SECONDS = 20.0
_HEADINGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class SourceSnapshotError(ValueError):
    """Raised when a source cannot be captured within the safety boundary."""


class _DiscardCookieJar(http.cookiejar.CookieJar):
    """Cookie jar that never stores or replays cookies across untrusted hosts."""

    def extract_cookies(self, response: Any, request: Any) -> None:
        return None


@dataclass(frozen=True, slots=True)
class _ValidatedDestination:
    canonical_url: str
    pinned_url: httpx.URL
    host_header: str
    sni_hostname: str


class _TextLimitReached(Exception):
    """Stops parsing once the retained text prefix can no longer change."""


class _VisibleTextParser(HTMLParser):
    """Extract human-visible text without accepting document instructions."""

    def __init__(self, text_limit: int | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_depth = 0
        self._text_limit = text_limit
        self._text_length = 0
        self._list_depth = 0
        self._block_start = 0
        self._new_block = False
        self._heading_level: int | None = None
        self._heading_start: int | None = None
        self._qualified_level: int | None = None
        self._separator = " "
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.casefold() in {"script", "style", "svg", "noscript"}:
            self._ignored_depth += 1
        elif not self._ignored_depth and tag in {"ol", "ul"}:
            if not self._list_depth and self._qualified_level is None:
                # Keep the heading attached even if it has no terminal colon.
                self._separator = "\n"
            self._list_depth += 1
        elif not self._ignored_depth and not self._list_depth and tag in _HEADINGS:
            level = int(tag[1])
            if (
                self._qualified_level is None
                and self._separator == " "
                and introduces_qualified_section("".join(self.parts[self._block_start :]))
            ):
                # An introductory paragraph can govern a group of subsections.
                self._qualified_level = min(self._heading_level or level, level)
                self._separator = "\n"
            elif self._qualified_level is None or level <= self._qualified_level:
                # Only a peer or ancestor releases a qualified section.
                self._qualified_level = None
                self._separator = "\n\n"
            self._heading_level = level
            self._heading_start = len(self.parts)
        elif not self._ignored_depth and tag in {"p", "div", "section", "article"}:
            # Empty wrappers before a heading do not replace the introduction.
            self._new_block = True

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() in {"script", "style", "svg", "noscript"} and self._ignored_depth:
            self._ignored_depth -= 1
        elif not self._ignored_depth and self._list_depth and tag in {"ol", "ul"}:
            self._list_depth -= 1
            if not self._list_depth and self._qualified_level is None:
                # Preserve the outer list boundary without inventing bullet text.
                self._separator = "\n\n"
        elif not self._ignored_depth and tag in _HEADINGS and self._heading_start is not None:
            title = "".join(self.parts[self._heading_start :])
            self._heading_start = None
            self._block_start = len(self.parts)
            if self._qualified_level is None and has_heading_qualifier(title):
                self._qualified_level = int(tag[1])
            # A Unicode line separator keeps a heading distinct from a list
            # opening without adding synthetic words to captured evidence.
            self._separator = "\u2028"

    def handle_data(self, data: str) -> None:
        if not self._ignored_depth and data.strip():
            if self._new_block:
                self._block_start = len(self.parts)
                self._new_block = False
            part = (self._separator if self.parts else "") + _normalized_text(data)
            self._separator = " "
            self.parts.append(part)
            if self._text_limit is not None:
                self._text_length += len(part)
                if self._text_length >= self._text_limit:
                    raise _TextLimitReached


def _normalized_text(value: str) -> str:
    return " ".join(value.split())


def visible_source_text(value: str, *, limit: int | None = None) -> str:
    """Normalize HTML text using the same parser as captured evidence.

    With ``limit``, return only the first ``limit`` characters, and stop parsing
    as soon as they are final instead of parsing the rest of the document.
    """

    parser = _VisibleTextParser(limit)
    try:
        parser.feed(value)
        parser.close()
    except _TextLimitReached:
        pass
    text = "".join(parser.parts)
    return text if limit is None else text[:limit]


def _parse_and_check_raw_url(raw_url: str) -> httpx.URL:
    cleaned = raw_url.strip()
    if not cleaned:
        raise SourceSnapshotError("Source snapshot requires an HTTP or HTTPS URL")
    if _CONTROL_CHARS_RE.search(cleaned):
        raise SourceSnapshotError("Source snapshot URL cannot contain control characters")
    try:
        parsed = httpx.URL(cleaned)
    except httpx.InvalidURL as error:
        raise SourceSnapshotError("Source snapshot URL is malformed") from error
    if parsed.scheme not in {"http", "https"} or not parsed.host:
        raise SourceSnapshotError("Source snapshot requires an HTTP or HTTPS URL")
    if parsed.userinfo or b"@" in parsed.netloc:
        raise SourceSnapshotError("Source snapshot URLs cannot contain credentials")
    if "%" in parsed.host or b"%" in parsed.raw_host:
        raise SourceSnapshotError("Source hostname is invalid")
    default_port = 443 if parsed.scheme == "https" else 80
    if parsed.port not in (None, default_port):
        raise SourceSnapshotError("Source snapshot only allows default HTTP/HTTPS ports")
    return parsed


def _github_raw_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned or _CONTROL_CHARS_RE.search(cleaned):
        return cleaned
    try:
        parsed = httpx.URL(cleaned)
    except httpx.InvalidURL:
        return cleaned
    if parsed.userinfo or b"@" in parsed.netloc:
        return cleaned
    if parsed.host not in {"github.com", "www.github.com"}:
        return cleaned
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 5 or parts[2] != "blob":
        return cleaned
    owner, repository, _, revision, *path = parts
    return str(
        httpx.URL(
            scheme="https",
            host="raw.githubusercontent.com",
            path=f"/{owner}/{repository}/{revision}/{'/'.join(path)}",
        )
    )


def _validate_public_destination(url: str) -> _ValidatedDestination:
    parsed = _parse_and_check_raw_url(url)
    default_port = 443 if parsed.scheme == "https" else 80
    host = parsed.host
    try:
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(
                host,
                default_port,
                type=socket.SOCK_STREAM,
            )
        }
    except OSError as error:
        raise SourceSnapshotError("Source hostname could not be resolved") from error
    if not addresses:
        raise SourceSnapshotError("Source hostname did not resolve to an address")
    for value in addresses:
        if not isinstance(value, str) or not is_public_unicast_ip(value):
            raise SourceSnapshotError("Source hostname resolves to non-public infrastructure")

    ipv4 = sorted(addr for addr in addresses if ipaddress.ip_address(addr).version == 4)
    pinned_ip = ipv4[0] if ipv4 else sorted(addresses)[0]

    canonical_url_obj = parsed.copy_with(
        port=None,
        path=parsed.path or "/",
        fragment=None,
    )
    pinned_url = canonical_url_obj.copy_with(host=pinned_ip)
    host_header = f"[{host}]" if ":" in host else host
    sni_hostname = parsed.raw_host.decode("ascii") if parsed.raw_host else host
    return _ValidatedDestination(
        canonical_url=str(canonical_url_obj),
        pinned_url=pinned_url,
        host_header=host_header,
        sni_hostname=sni_hostname,
    )


def _validate_public_url(url: str) -> str:
    return _validate_public_destination(url).canonical_url


def _response_text(response: httpx.Response, body: bytes) -> str:
    content_type = response.headers.get("content-type", "").split(";", 1)[0].casefold()
    if content_type and not (
        content_type.startswith("text/")
        or content_type in {"application/json", "application/xml", "application/xhtml+xml"}
    ):
        raise SourceSnapshotError(f"Source content type {content_type} is not text")
    encoding = response.encoding or "utf-8"
    decoded = body.decode(encoding, errors="replace")
    if "html" in content_type or "<html" in decoded[:500].casefold():
        return visible_source_text(decoded, limit=MAX_SNAPSHOT_TEXT)
    return _normalized_text(decoded)[:MAX_SNAPSHOT_TEXT]


def _build_snapshot_client() -> httpx.Client:
    return httpx.Client(
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(6.0, connect=2.0),
        limits=httpx.Limits(max_keepalive_connections=0),
        cookies=_DiscardCookieJar(),
        verify=default_verify_context(),
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0 Safari/537.36 "
                "SentrySearch-Evidence-Capture/1.0"
            ),
            "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.1",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )


def capture_source_snapshot(
    source: Mapping[str, Any],
    *,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    max_wall_seconds: float = MAX_SNAPSHOT_WALL_SECONDS,
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Capture one public text source with bounded redirects, bytes, and time."""

    raw_url = str(source.get("url") or "").strip()
    requested_url = _github_raw_url(raw_url)
    captured_at = (now or datetime.now(UTC)).isoformat()
    owned_client = client is None
    active_client = client if client is not None else _build_snapshot_client()
    deadline = monotonic_clock() + max_wall_seconds
    try:
        current_url = requested_url
        final_canonical_url = requested_url
        response: httpx.Response | None = None
        for _ in range(MAX_REDIRECTS + 1):
            remaining = deadline - monotonic_clock()
            if remaining <= 0:
                raise SourceSnapshotError("Source snapshot exceeded wall-clock deadline")
            destination = _validate_public_destination(current_url)
            final_canonical_url = destination.canonical_url
            remaining = deadline - monotonic_clock()
            if remaining <= 0:
                raise SourceSnapshotError("Source snapshot exceeded wall-clock deadline")
            hop_timeout = httpx.Timeout(min(6.0, remaining), connect=min(2.0, remaining))
            with active_client.stream(
                "GET",
                destination.pinned_url,
                headers={"Host": destination.host_header},
                extensions={"sni_hostname": destination.sni_hostname},
                timeout=hop_timeout,
            ) as streamed:
                if streamed.status_code in {301, 302, 303, 307, 308}:
                    location = streamed.headers.get("location")
                    if not location:
                        raise SourceSnapshotError("Source redirect did not provide a location")
                    try:
                        current_url = urljoin(destination.canonical_url, location)
                    except ValueError as error:
                        raise SourceSnapshotError(
                            "Source redirect location is malformed"
                        ) from error
                    continue
                streamed.raise_for_status()
                chunks: list[bytes] = []
                byte_count = 0
                for chunk in streamed.iter_bytes():
                    if monotonic_clock() > deadline:
                        raise SourceSnapshotError("Source snapshot exceeded wall-clock deadline")
                    byte_count += len(chunk)
                    if byte_count > MAX_SNAPSHOT_BYTES:
                        raise SourceSnapshotError("Source exceeded the snapshot byte limit")
                    chunks.append(chunk)
                response = httpx.Response(
                    streamed.status_code,
                    headers={
                        key: value
                        for key, value in streamed.headers.items()
                        if key.casefold() not in {"content-encoding", "content-length"}
                    },
                    content=b"".join(chunks),
                    request=streamed.request,
                )
                break
        else:
            raise SourceSnapshotError("Source exceeded the redirect limit")
        if response is None or response.is_redirect:
            raise SourceSnapshotError("Source exceeded the redirect limit")
        body = response.content
        text = _response_text(response, body)
        if not text:
            raise SourceSnapshotError("Source did not contain readable text")
        return {
            "status": "captured",
            "capturedAt": captured_at,
            "finalUrl": final_canonical_url,
            "contentType": response.headers.get("content-type", "Unknown").split(";", 1)[0],
            "sha256": sha256(text.encode("utf-8")).hexdigest(),
            "text": text,
            "pageAge": str(source.get("page_age") or source.get("pageAge") or "").strip() or None,
        }
    except (httpx.HTTPError, SourceSnapshotError, UnicodeError) as error:
        return {
            "status": "unavailable",
            "capturedAt": captured_at,
            "finalUrl": requested_url,
            "contentType": None,
            "sha256": None,
            "text": None,
            "pageAge": str(source.get("page_age") or source.get("pageAge") or "").strip() or None,
            "reason": str(error),
        }
    finally:
        if owned_client:
            active_client.close()


def capture_source_snapshots(
    sources: Iterable[Mapping[str, Any]],
    *,
    fetcher: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    batch_timeout_seconds: float = MAX_SNAPSHOT_BATCH_SECONDS,
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> list[dict[str, Any]]:
    """Enrich a bounded source catalog concurrently while preserving source order."""

    source_list = [dict(source) for source in sources]
    batch = source_list[:MAX_SNAPSHOT_SOURCES]
    captured: dict[int, Mapping[str, Any]] = {}

    def _timeout_record(index: int) -> dict[str, Any]:
        return {
            "status": "unavailable",
            "capturedAt": datetime.now(UTC).isoformat(),
            "finalUrl": str(source_list[index].get("url") or ""),
            "contentType": None,
            "sha256": None,
            "text": None,
            "pageAge": str(
                source_list[index].get("page_age") or source_list[index].get("pageAge") or ""
            ).strip()
            or None,
            "reason": "Source snapshot batch deadline exceeded",
        }

    def _collect(
        executor: ThreadPoolExecutor,
        submit_source: Callable[[Mapping[str, Any]], Any],
    ) -> None:
        batch_deadline = monotonic_clock() + batch_timeout_seconds
        futures = {
            executor.submit(submit_source, source): index for index, source in enumerate(batch)
        }
        try:
            remaining = max(0.0, batch_deadline - monotonic_clock())
            for future in as_completed(futures, timeout=remaining):
                index = futures[future]
                try:
                    captured[index] = future.result()
                except Exception as error:  # pragma: no cover - defensive fetcher boundary
                    captured[index] = {
                        "status": "unavailable",
                        "capturedAt": datetime.now(UTC).isoformat(),
                        "finalUrl": str(source_list[index].get("url") or ""),
                        "contentType": None,
                        "sha256": None,
                        "text": None,
                        "pageAge": None,
                        "reason": f"Snapshot worker failed: {type(error).__name__}",
                    }
        except FuturesTimeoutError:
            for future, index in futures.items():
                if index not in captured:
                    future.cancel()
                    captured[index] = _timeout_record(index)

    if batch:
        if fetcher is not None:
            executor = ThreadPoolExecutor(max_workers=SNAPSHOT_WORKERS)
            try:
                _collect(executor, fetcher)
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
        else:
            shared_client = _build_snapshot_client()
            executor = ThreadPoolExecutor(max_workers=SNAPSHOT_WORKERS)
            try:
                _collect(
                    executor,
                    lambda source: capture_source_snapshot(
                        source,
                        client=shared_client,
                        monotonic_clock=monotonic_clock,
                    ),
                )
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
                shared_client.close()

    enriched: list[dict[str, Any]] = []
    for index, source in enumerate(source_list):
        item = dict(source)
        item["contentSnapshot"] = dict(
            captured.get(
                index,
                {
                    "status": "unavailable",
                    "capturedAt": datetime.now(UTC).isoformat(),
                    "finalUrl": str(source.get("url") or ""),
                    "contentType": None,
                    "sha256": None,
                    "text": None,
                    "pageAge": str(source.get("page_age") or "").strip() or None,
                    "reason": "Source was outside the bounded capture set",
                },
            )
        )
        enriched.append(item)
    return enriched
