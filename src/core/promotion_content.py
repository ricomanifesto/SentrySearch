"""Representation-aware text projection for the explicit promotion marker."""

from __future__ import annotations

from html import escape, unescape
from html.parser import HTMLParser
import re
import threading
from typing import Any, Literal

from markdown_it import MarkdownIt
from markdown_it.common.html_blocks import block_names

Representation = Literal["text", "html", "markdown", "authored", "rss"]
_MARKER = re.compile(r"\[\s*virtual\s+event\s*\]", re.IGNORECASE)
_MIN_MARKER_LEN = len("[virtual event]")
_MARKER_SUBSEQUENCE = "virtualevent]"
_BACKSLASH_PUNCT = re.compile(r'\\([!"#$%&\'()*+,\-./:;<=>?@\[\\\]^_`{|}~])')
# Zero-width inline separators allowed between consecutive letters of "virtual"
# in Markdown without HTML tags, images, or reference links. Possessive/atomic
# groups guarantee strictly linear O(n) scanning with zero regex backtracking.
_PLAIN_GAP = r"[*_~\\\[\]]*+"
_CODE_GAP = r"(?>[*_~`\\\[\]]|(?<=`)[ \r\n]|[ \r\n](?=`))*+"
_VIRTUAL_INLINE_PLAIN = re.compile(
    _PLAIN_GAP.join(["v", r"[i\u0130\u0131]", "r", "t", "u", "a", "l"]),
    re.IGNORECASE,
)
_VIRTUAL_INLINE_CODE = re.compile(
    _CODE_GAP.join(["v", r"[i\u0130\u0131]", "r", "t", "u", "a", "l"]),
    re.IGNORECASE,
)
_PAREN_GLUED_PLAIN = re.compile(r"\)" + _PLAIN_GAP + r"[i\u0130\u0131rtual]", re.IGNORECASE)
_PAREN_GLUED_CODE = re.compile(r"\)" + _CODE_GAP + r"[i\u0130\u0131rtual]", re.IGNORECASE)
_IGNORED_TAGS = frozenset({"script", "style", "svg", "noscript"})
_VALID_REPRESENTATIONS = frozenset({"text", "html", "markdown", "authored", "rss"})
_THREAD_PARSERS = threading.local()


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.metadata: list[str] = []
        self.ignored = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _IGNORED_TAGS:
            self.ignored += 1
        if self.ignored:
            return
        if tag in block_names or tag == "br":
            self.parts.append("\n")
        for name, value in attrs:
            if name in {"alt", "title"} and value:
                self.metadata.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in _IGNORED_TAGS and self.ignored:
            self.ignored -= 1
        if not self.ignored and tag in block_names:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.ignored:
            self.parts.append(data)


def _parser() -> MarkdownIt:
    return MarkdownIt("gfm-like", {"linkify": False, "strikethrough_single_tilde": True})


def _literal_html(_renderer: Any, tokens: Any, index: int, _options: Any, _env: Any) -> str:
    return escape(tokens[index].content, quote=False)


def _source_special(_renderer: Any, tokens: Any, index: int, _options: Any, _env: Any) -> str:
    # Preserve source-HTML entity labels escaped in Markdown, without decoding
    # entity-produced ampersands again or changing literal code tokens.
    token = tokens[index]
    if token.info == "escape" and token.content == "&":
        return "&"
    return escape(token.content, quote=False)


def _thread_parsers() -> tuple[MarkdownIt, MarkdownIt]:
    """Return thread-local MarkdownIt instances so concurrent readers never share mutable parser state."""

    parsers: tuple[MarkdownIt, MarkdownIt] | None = getattr(_THREAD_PARSERS, "parsers", None)
    if parsers is None:
        markdown_parser = _parser()
        markdown_parser.add_render_rule("html_inline", _literal_html)
        markdown_parser.add_render_rule("html_block", _literal_html)
        authored_parser = _parser().disable("text_join")
        authored_parser.add_render_rule("text_special", _source_special)
        parsers = (markdown_parser, authored_parser)
        _THREAD_PARSERS.parsers = parsers
    return parsers


def _may_contain_promotion_marker(value: str) -> bool:
    """Sound necessary-condition prefilter (zero false negatives).

    1. Every character of ``[virtualevent]`` must originate from ``value`` in order,
       either literally or via an HTML character reference starting with ``&``.
       Handles U+0130 (İ) and U+0131 (ı), which match ``i`` under Python's ``re.IGNORECASE``.
    2. When ``candidate`` contains no HTML tags/autolinks (``<``), Markdown images
       (``![``), or full reference links (``][``), the letters of ``virtual`` can
       only be joined across inline formatting/code-span delimiters or an inline
       link closing ``)`` immediately glued to the next letter of ``virtual``.
    """

    if len(value) < _MIN_MARKER_LEN:
        return False
    if "&" in value:
        candidate = unescape(_BACKSLASH_PUNCT.sub(r"\1", value) if "\\" in value else value)
    else:
        if "[" not in value or "]" not in value:
            return False
        candidate = value
    lower = candidate.lower()
    if "\u0131" in lower:
        lower = lower.replace("\u0131", "i")
    pos = lower.find("[")
    if pos == -1:
        return False
    for ch in _MARKER_SUBSEQUENCE:
        pos = lower.find(ch, pos + 1)
        if pos == -1:
            return False
    if "<" in candidate or "![" in candidate or "][" in candidate:
        return True
    has_code = "`" in candidate
    virtual_re = _VIRTUAL_INLINE_CODE if has_code else _VIRTUAL_INLINE_PLAIN
    if virtual_re.search(candidate) is not None:
        return True
    if "](" in candidate:
        glued_re = _PAREN_GLUED_CODE if has_code else _PAREN_GLUED_PLAIN
        if glued_re.search(candidate) is not None:
            return True
    return False


def _rendered_has_marker(rendered_html: str) -> bool:
    parser = _HTMLText()
    parser.feed(rendered_html)
    parser.close()
    if _MARKER.search("".join(parser.parts)):
        return True
    return any(_MARKER.search(text) for text in parser.metadata)


def has_promotion_marker(value: str, *, representation: Representation = "authored") -> bool:
    """Check one field, never concatenate records or reparse rendered text.

    Authored prose has no stored format attestation: check both reader Markdown
    and source HTML semantics. Explicit formats use only their own projection.
    """

    if representation not in _VALID_REPRESENTATIONS:
        raise ValueError("Unsupported promotion-content representation")
    if representation == "text":
        if len(value) < _MIN_MARKER_LEN or "[" not in value or "]" not in value:
            return False
        return bool(_MARKER.search(value))
    if representation == "rss":
        if len(value) < _MIN_MARKER_LEN:
            return False
        decoded = unescape(value) if "&" in value else value
        if not _may_contain_promotion_marker(decoded):
            return False
        return _rendered_has_marker(decoded)
    if not _may_contain_promotion_marker(value):
        return False
    if representation == "html":
        return _rendered_has_marker(value)
    markdown_parser, authored_parser = _thread_parsers()
    if representation == "markdown":
        return _rendered_has_marker(markdown_parser.render(value))
    if _rendered_has_marker(markdown_parser.render(value)):
        return True
    # Without raw HTML tags or backslash-escaped ampersands, _AUTHORED produces
    # the exact same visible text and attribute metadata as _MARKDOWN.
    if "<" not in value and "\\&" not in value:
        return False
    return _rendered_has_marker(authored_parser.render(value))
