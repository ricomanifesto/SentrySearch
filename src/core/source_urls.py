"""One HTTP URL parser with two named canonical forms.

Source URLs are compared for two different purposes, and the purposes need
different equivalence rules:

``canonical_source_url``
    The stored identity of a researched source. It is what request-local source
    IDs are assigned to, what ``webSearchSources.primarySources`` persists, and
    what the persist-time ledger consistency gate compares. It must never change
    a URL that a retained report already stores, so it only removes what is not
    part of the resource identity: the fragment, plus scheme and host case.
    The path, trailing slash, and query string are kept exactly.

``attestation_match_key``
    A comparison key used only while attesting model-cited URLs against the
    researched catalog. Models routinely drop the scheme, add or remove a
    trailing slash, reorder query parameters, or keep marketing parameters, so
    this key ignores the scheme, trailing slashes, query order, ``utm_*``,
    ``fbclid``, and ``gclid``. It is never stored or rendered.

Both reject anything that is not an absolute ``http`` or ``https`` URL with a
network location. ``tests/test_source_urls.py`` pins every rule that differs.
"""

from __future__ import annotations

from collections.abc import Collection
import re
import string
from urllib.parse import SplitResult, parse_qsl, urlencode, urlsplit, urlunsplit

_TRACKING_PARAMETERS = frozenset({"fbclid", "gclid"})
_TRACKING_PREFIX = "utm_"

_LINK_START = re.compile(r"\]\([ \t]*")
_HTTP_START = re.compile(r"<?https?://", re.IGNORECASE)
_BRACKETED_TARGET = re.compile(r"<((?:\\.|[^\\<>])*)>")
# An optional quoted title may sit between the target and the closing parenthesis.
_LINK_END = re.compile(
    r"""(?:[ \t]+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\)))?[ \t]*\)"""
)
# Reports saved before targets were escaped wrote the URL as it was, up to the first ")".
_UNESCAPED_TARGET = re.compile(r"(https?://[^)\s]+)\)")
_ESCAPED_PUNCTUATION = re.compile(r"\\([!-/:-@\[-`{-~])")
# Markdown changes these inside a target unless they are escaped. "&copy;" is one.
_SPECIAL_IN_TARGET = re.compile(r"[\\<>]|&(?=#?[A-Za-z0-9]+;)")
_SPECIAL_IN_LABEL = re.compile(r"[\\\[\]<>`]|(?<=\])\(")
_SPACE_OR_CONTROL = re.compile(r"[\x00-\x20\x7f]")
# Brackets belong only around the whole host, as in user@[2001:db8::1]:443.
_AUTHORITY = re.compile(r"[^\[\]]*|(?:[^\[\]]*@)?\[[^\[\]]*\](?::[^\[\]@]*)?")


def split_url(value: object) -> SplitResult | None:
    """Split URL text from a model or source, or return None when it is malformed."""

    try:
        # urlsplit raises on unbalanced or invalid brackets, such as evil[.]com.
        parts = urlsplit(str(value or "").strip())
    except ValueError:
        return None
    # Browsers end the host at a backslash, but urlsplit does not. Older urlsplit
    # versions also ignore text beside a bracketed host instead of raising.
    if "\\" in parts.netloc or not _AUTHORITY.fullmatch(parts.netloc):
        return None
    return parts


def url_hostname(value: object) -> str:
    """Return the lowercase host, or an empty string when there is none."""

    parts = split_url(value)
    return (parts.hostname or "").casefold() if parts else ""


def has_valid_port(parts: SplitResult) -> bool:
    """Return whether the port is absent or a number from 0 to 65535."""

    try:
        _ = parts.port
    except ValueError:
        return False
    return True


def parse_http_url(value: object) -> SplitResult | None:
    """Return the split URL when ``value`` is an absolute HTTP(S) URL."""

    parts = split_url(value)
    if parts is None or parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    return parts


def canonical_source_url(value: object) -> str:
    """Return the stored source identity, or an empty string when invalid."""

    parts = parse_http_url(value)
    if parts is None:
        return ""
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path or "", parts.query, "")
    )


def attestation_match_key(value: object) -> str:
    """Return the tolerant attestation comparison key, or an empty string."""

    parts = parse_http_url(value)
    if parts is None:
        return ""
    path = parts.path.rstrip("/") or "/"
    query = urlencode(
        sorted(
            (key, item)
            for key, item in parse_qsl(parts.query, keep_blank_values=True)
            if not key.lower().startswith(_TRACKING_PREFIX)
            and key.lower() not in _TRACKING_PARAMETERS
        )
    )
    suffix = f"?{query}" if query else ""
    return f"{parts.netloc.lower()}{path}{suffix}"


def _bare_target_end(text: str, start: int) -> int | None:
    """Return where a bare Markdown target ends, or None when its parentheses never balance."""

    depth = 0
    position = start
    while position < len(text) and text[position] > " " and text[position] != "\x7f":
        character = text[position]
        if character == "\\" and text[position + 1 : position + 2] in set(string.punctuation):
            position += 1
        elif character == "(":
            depth += 1
        elif character == ")":
            if depth == 0:
                break
            depth -= 1
        position += 1
    return None if depth else position


def bracketed_link_target(url: str) -> str:
    """Write a Markdown link target that can hold any URL."""

    escaped = _SPECIAL_IN_TARGET.sub(r"\\\g<0>", url)
    return f"<{escaped}>"


def markdown_link_target(url: str) -> str:
    """Write a URL as a Markdown link target that ``markdown_link_urls`` reads back."""

    if _SPACE_OR_CONTROL.search(url) or _SPECIAL_IN_TARGET.search(url):
        return bracketed_link_target(url)
    return url if _bare_target_end(url, 0) == len(url) else bracketed_link_target(url)


def markdown_url_link(url: str) -> str:
    """Write a Markdown link that shows its own URL."""

    label = _SPECIAL_IN_LABEL.sub(r"\\\g<0>", url)
    return f"[{label}]({markdown_link_target(url)})"


def markdown_link_urls(line: str, saved_urls: Collection[str] = ()) -> list[str]:
    """Return every HTTP(S) link target in one Markdown line.

    Unescaped character references stay as written, because reports saved before
    targets were escaped carry them that way. For the same reason, an unescaped
    target that is exactly one of ``saved_urls`` stands for that URL, unless a
    reader would open a longer one.
    Raise ``ValueError`` for a target that starts like a link but cannot be read,
    so a caller comparing links never overlooks one.
    """

    urls: list[str] = []
    position = 0
    while opening := _LINK_START.search(line, position):
        position = opening.end()
        if not _HTTP_START.match(line, position):
            continue
        end: int | None
        if bracketed := _BRACKETED_TARGET.match(line, position):
            target, end = bracketed[1], bracketed.end()
        else:
            end = _bare_target_end(line, position)
            target = line[position:end]
        readable = end is not None and _LINK_END.match(line, end)
        unescaped = _UNESCAPED_TARGET.match(line, position)
        if unescaped and unescaped[1] in saved_urls and (not readable or unescaped.end(1) == end):
            urls.append(unescaped[1])
            position = unescaped.end()
            continue
        if end is None or not readable:
            raise ValueError("Markdown link target cannot be read")
        urls.append(_ESCAPED_PUNCTUATION.sub(r"\1", target))
        position = end
    return urls
