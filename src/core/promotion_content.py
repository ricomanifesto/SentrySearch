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
# Letters can be left out of the visible text only by a tag, comment or autolink
# ("<"), an image, a link target or label, a link definition ("["), a fence info
# string, an extra table cell ("|") or a block past the parser's nesting limit. Each
# begins with one of these openers before its first letter. Text on both sides of a
# definition, a cell or a nested block is separated by whitespace, so those three
# cannot join two halves of a word, and a digit before an opener would be visible.
_HIDDEN_IN_WORD = r"[^a-z0-9]*?(?:<|!\[|\][(\[]|```|~~~)"
_HIDDEN_BETWEEN_WORDS = r"[^a-z]*?(?:[<\[|]|\]\(|```|~~~|[\r\n][^a-z\r\n]{5})"
# An image description also leaves out code, escapes and character references.
_HIDDEN_IN_IMAGE = r"[^a-z0-9]*?(?:[<`\\&]|!\[|\][(\[])"


def _split_marker_pattern(in_word: str, between_words: str) -> re.Pattern[str]:
    """Match the marker's letters in lowercase text, up to where some may be hidden.

    After each letter comes either text that can hide letters, which ends the match,
    or the marker's next letter with no other letter before it. Possessive gaps keep
    the scan linear.
    """

    pattern = "t"
    for letter in reversed("virtualeven"):
        hidden = between_words if letter == "l" else in_word
        pattern = f"{letter}(?:{hidden}|[^a-z]*+{pattern})"
    return re.compile(pattern)


_SPLIT_MARKER = _split_marker_pattern(_HIDDEN_IN_WORD, _HIDDEN_BETWEEN_WORDS)
_SPLIT_IMAGE_MARKER = _split_marker_pattern(_HIDDEN_IN_IMAGE, _HIDDEN_IN_IMAGE)
# An autolink's text is decoded before it is shown: percent escapes and international
# host names. Its source does not tell which letters appear, so it needs the render.
_AUTOLINK = re.compile(r"<[^<>\x01-\x20:@]*+[:@]")
# A plain link target. Outside an autolink, none of these characters can be shown as "[",
# end a hidden part of the text or begin another, and the target ends at this ")".
_PLAIN_TARGET = re.compile(r"\]\([a-zA-Z0-9/:._?=#%+-]*+\)")
_CHARACTER_REFERENCE = re.compile(r"&[#\w]++;")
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


def _description(tokens: Any, *, plain: bool) -> str:
    """Return an image description, with or without the text that Markdown marks up."""

    parts: list[str] = []
    for token in tokens or []:
        if token.type == "text" or (
            not plain and token.type in {"text_special", "code_inline", "html_inline"}
        ):
            parts.append(token.content)
        elif token.type == "image":
            parts.append(_description(token.children, plain=plain))
        elif token.type == "softbreak" or (token.type == "hardbreak" and not plain):
            parts.append("\n")
    return "".join(parts)


def _image(renderer: Any, tokens: Any, index: int, options: Any, env: Any) -> str:
    """Render an image so a marker is found in its description however it is read.

    Readers see the whole description. Code, escapes, character references, tags and
    hard line breaks can also split a marker, so it is repeated without them.
    """

    token = tokens[index]
    token.attrSet("alt", _description(token.children, plain=False))
    plain = escape(_description(token.children, plain=True))
    return f'{renderer.renderToken(tokens, index, options, env)}<img alt="{plain}">'


def _thread_parsers() -> tuple[MarkdownIt, MarkdownIt]:
    """Return thread-local MarkdownIt instances so concurrent readers never share mutable parser state."""

    parsers: tuple[MarkdownIt, MarkdownIt] | None = getattr(_THREAD_PARSERS, "parsers", None)
    if parsers is None:
        # Joined text no longer tells which part of an image description was escaped.
        markdown_parser = _parser().disable("text_join")
        markdown_parser.add_render_rule("text_special", _literal_html)
        markdown_parser.add_render_rule("html_inline", _literal_html)
        markdown_parser.add_render_rule("html_block", _literal_html)
        markdown_parser.add_render_rule("image", _image)
        authored_parser = _parser().disable("text_join")
        authored_parser.add_render_rule("text_special", _source_special)
        authored_parser.add_render_rule("image", _image)
        parsers = (markdown_parser, authored_parser)
        _THREAD_PARSERS.parsers = parsers
    return parsers


def _decoded_lower(value: str) -> str:
    if "&" in value:
        value = unescape(_BACKSLASH_PUNCT.sub(r"\1", value) if "\\" in value else value)
    return value.lower().replace("\u0131", "i")


def _may_contain_promotion_marker(value: str) -> bool:
    """Rule out the marker without rendering. A true answer only means "render it".

    1. Every character of ``[virtualevent]`` must originate from ``value`` in order,
       either literally or via an HTML character reference starting with ``&``.
       Handles U+0130 (İ) and U+0131 (ı), which match ``i`` under Python's ``re.IGNORECASE``.
    2. The letters of the marker must follow each other with no other letter between
       them, except where a construct that can hide letters begins. Text that is
       decoded while rendering is not judged here and always counts as possible.
    """

    if len(value) < _MIN_MARKER_LEN:
        return False
    if "&" not in value and ("[" not in value or "]" not in value):
        return False
    lower = _decoded_lower(value)
    pos = lower.find("[")
    if pos == -1:
        return False
    for ch in _MARKER_SUBSEQUENCE:
        pos = lower.find(ch, pos + 1)
        if pos == -1:
            return False
    # The HTML parser rejects some "<![" sections; keep reporting those as errors.
    if "<![" in value or _AUTOLINK.search(value):
        return True
    # The authored projection leaves an escaped ampersand bare, so a reference decoded
    # after it can complete a second one: "\\&&#35;118;" is shown as "v".
    if "\\&" in value and _CHARACTER_REFERENCE.search(value):
        return True
    if "](" in value:
        # A plain target cannot hold the marker's "[", and a "(" that is shown breaks a
        # marker around it. So no shown marker loses a letter when these are taken out.
        # The "]" stays, so the text on either side cannot join into a reference.
        value = _PLAIN_TARGET.sub("]", value)
        lower = _decoded_lower(value)
    if "![" in value and _SPLIT_IMAGE_MARKER.search(value.lower().replace("\u0131", "i")):
        return True
    return _SPLIT_MARKER.search(lower) is not None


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
