"""The two canonical URL forms share one parser and differ only where documented."""

import pytest

from src.api.report_projection import get_report_sources
from src.core.reporting_signals import extract_operational_indicators, normalize_reporting_url
from src.core.source_leads import extract_claims_free_sources
from src.core.source_urls import attestation_match_key, canonical_source_url, parse_http_url
from src.storage.reader_state import ReaderStateMaintenance

# Malformed on every Python version, even where urlsplit returns a result.
MALFORMED_URLS = [
    "http://[bad",
    "hxxps://evil[.]com/path",
    "https://evil[.]com/path",
    "https://evil.com[:]8443/path",
    "https://ex\u2100mple.com/path",
    "https://10.0.0.5\\@vendor.com/path",
    "https://[2606:4700::1111]evil.com/path",
    "https://evil.com[2606:4700::1111]/path",
    "https://user@[2606:4700::1111]]:8443/path",
    "https://user[2606:4700::1111]@evil.com/path",
    "https://[2606:4700::1111]:user@evil.com/path",
]


@pytest.mark.parametrize(
    "value",
    ["   ", None, "ftp://example.org/file", "/relative/path", *MALFORMED_URLS],
)
def test_both_forms_reject_non_http_values(value):
    assert parse_http_url(value) is None
    assert canonical_source_url(value) == ""
    assert attestation_match_key(value) == ""


def test_both_forms_lowercase_the_host_and_drop_the_fragment():
    url = "HTTPS://Research.Vendor.COM/Report#section-2"

    assert canonical_source_url(url) == "https://research.vendor.com/Report"
    assert attestation_match_key(url) == "research.vendor.com/Report"


def test_stored_identity_keeps_the_scheme_but_attestation_ignores_it():
    assert canonical_source_url("http://vendor.com/a") != canonical_source_url(
        "https://vendor.com/a"
    )
    assert attestation_match_key("http://vendor.com/a") == attestation_match_key(
        "https://vendor.com/a"
    )


def test_stored_identity_keeps_a_trailing_slash_but_attestation_ignores_it():
    assert canonical_source_url("https://vendor.com/a/") == "https://vendor.com/a/"
    assert attestation_match_key("https://vendor.com/a/") == attestation_match_key(
        "https://vendor.com/a"
    )


def test_stored_identity_keeps_tracking_parameters_but_attestation_drops_them():
    url = "https://vendor.com/a?utm_source=x&id=7&fbclid=y&gclid=z"

    assert canonical_source_url(url) == url
    assert attestation_match_key(url) == "vendor.com/a?id=7"


def test_stored_identity_keeps_query_order_but_attestation_sorts_it():
    assert canonical_source_url("https://vendor.com/a?b=2&a=1") == "https://vendor.com/a?b=2&a=1"
    assert attestation_match_key("https://vendor.com/a?b=2&a=1") == attestation_match_key(
        "https://vendor.com/a?a=1&b=2"
    )


@pytest.mark.parametrize("url", MALFORMED_URLS)
def test_stored_records_with_a_malformed_source_url_stay_readable(url):
    good = {"url": "https://vendor.com/report", "title": "Vendor report"}
    sources = [{"url": url, "title": "Broken citation"}, good]
    report = {"web_sources": sources}

    assert [source.url for source in get_report_sources(report)] == [good["url"]]
    assert [source.url for source in extract_claims_free_sources(report)] == [good["url"]]
    assert ReaderStateMaintenance._source_count_from_values(sources, None) == 1


@pytest.mark.parametrize("url", MALFORMED_URLS)
def test_malformed_article_urls_have_no_reporting_identity(url):
    assert normalize_reporting_url(url) == ""
    assert extract_operational_indicators("Beacons to payload.net", source_url=url) == (
        "payload.net",
    )
