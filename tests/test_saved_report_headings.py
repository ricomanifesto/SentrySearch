"""Finding the sections of a saved report without parsing all of its Markdown."""

import random

from markdown_it import MarkdownIt

from src.core import markdown_generator
from src.core.markdown_generator import findings_first_markdown, without_evaluation_markdown

HEADER = (
    "# Threat Intelligence Profile: Sample\n\n**Quality Score**: 4.2\n\n---\n\n"
    "## Profile Metadata\n\nSaved first.\n\n"
)
FINDINGS = "## Tool Overview\n\nWhat it does.\n\n## Technical Details\n\n"
ROWS = "| Name | Detail |\n|---|---|\n" + "| loader | Runs `payload.exe` from the share. |\n" * 400
RULE = "\n```yaml\n## a comment, not a section\ntitle: Example\n```\n\n"
APPENDIX = "## Quality Assessment Report\n\n### Summary\n\n- **Overall**: 4.2\n"
SAVED_REPORT = HEADER + FINDINGS + ROWS + RULE + APPENDIX


def test_a_saved_report_is_reordered_without_parsing_its_body(monkeypatch):
    parsed = []

    class RecordingParser(MarkdownIt):
        def parse(self, src, env=None):
            parsed.append(len(src))
            return super().parse(src, env)

    monkeypatch.setattr(markdown_generator, "MarkdownIt", RecordingParser)
    shown = findings_first_markdown(without_evaluation_markdown(SAVED_REPORT))

    # The blank line above the hidden appendix goes with it.
    rule = RULE.removesuffix("\n")
    assert shown == (
        "# Threat Intelligence Profile: Sample\n\n---\n\n"
        f"{FINDINGS}{ROWS}{rule}## Profile Metadata\n\nSaved first.\n\n"
    )
    assert sum(parsed) < 1_000 < len(SAVED_REPORT)


def test_only_the_scores_and_the_appendix_are_hidden():
    header = "# Saved report\n\n**Quality Score**: 4.2\n\n---\n\n"
    kept = "**Quality Score**: how vendors rate it\n\n## Tool Overview\n\nWhat it does.\n\n"
    after = "# Analyst notes\n\nStill needed.\n"

    shown = without_evaluation_markdown(header + kept + APPENDIX + "\n" + after)

    assert shown == "# Saved report\n\n---\n\n" + kept + after


PIECES = """\
# Threat Intelligence Profile: X|## Profile Metadata|## Tool Overview|## Technical Details
## Quality Assessment Report|### Summary|## References and Intelligence Sharing|text|text|||||
- item|  - sub|1. one|> quote|> ## quoted|- ```|- ## in a list|```|```text|~~~|````|  ```|   ## x
  ## Tool Overview|\t## tab|    ## code|---|===|--|<div>|</div>|<!-- c|-->|<user> wrote|##|#|##no
###|## A #|***|_ _ _|[foo]: /u|'title|`code` ``` x|``` a`b|\x0b## v|\u2028## u|## T\x0c|-|+ x
\u00a0## n|\x00## z|1) - > x|\\## esc|```\t|~~~ a`b|\x85---|\x1c|= |\u3000|text\u3000
**Quality Score**: 4|**Quality Gate**: pass|**Quality Score**: 4  | <div>| ~~~|  ~~~"""


def _documents(count):
    choose = random.Random(20261229)
    pieces = [piece for line in PIECES.split("\n") for piece in line.split("|")]
    pieces += ["| a | b |", "|---|---|"]
    for _ in range(count):
        ending = choose.choice(["\n", "\n", "\r\n", "\r"])
        body = ending.join(choose.choices(pieces, k=choose.randint(1, 14)))
        yield choose.choice(["", HEADER.replace("\n", ending)]) + body + choose.choice(["", ending])


def test_sections_match_the_markdown_parser_on_mixed_documents():
    for markdown in _documents(4_000):
        blocks = MarkdownIt("commonmark").disable("inline").parse(markdown)
        expected = [
            (int(block.tag[1]), block.map[0])
            for block in blocks
            if block.type == "heading_open"
            and block.map
            and not block.level
            and block.tag in {"h1", "h2"}
        ]
        lines = markdown_generator._markdown_lines(markdown)
        assert markdown_generator._top_level_headings(markdown, lines) == expected, repr(markdown)
