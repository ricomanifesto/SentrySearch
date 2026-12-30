"""Extract provider source metadata for a validation run."""

import logging
import re
from datetime import datetime, timezone
from typing import List

logger = logging.getLogger(__name__)

_YEAR_PATTERN = re.compile(r"\b(20\d{2})\b")


class SectionSources:
    """Source collection shared by sequential and parallel section validation."""

    web_search_sources: list[dict]

    def _extract_web_search_sources_from_response(
        self, response, section_name: str, tool_name: str
    ) -> List[dict]:
        """
        Extract web search sources from model's response based on official API format

        Args:
            response: model API response object
            section_name: Name of section being enhanced
            tool_name: Name of the threat/tool

        Returns:
            List of source dictionaries with metadata
        """
        sources = []
        accessed_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        sdk_sources = getattr(response, "web_search_sources", None) or []
        if sdk_sources:
            for result in sdk_sources:
                url = result.get("url", "")
                title = result.get("title", "")
                if not url:
                    continue
                sources.append(
                    {
                        "url": url,
                        "title": title or self._extract_domain(url),
                        "domain": self._extract_domain(url),
                        "snippet": "",
                        "publishedDate": self._parse_page_age(result.get("page_age", "unknown")),
                        "accessedDate": accessed_date,
                        "relevanceToSection": section_name,
                        "toolContext": tool_name,
                        "searchPhase": "enhancement",
                        "contentType": self._classify_content_type(url, title),
                        "pageAge": result.get("page_age", "unknown"),
                        "evidenceOrigin": result.get("origin", "web_search_call"),
                    }
                )
            logger.debug(
                "Extracted %d OpenRouter web search sources for %s",
                len(sources),
                section_name,
            )
            return sources

        blocks_seen = 0
        tool_result_blocks = 0
        search_results_seen = 0
        if hasattr(response, "content") and response.content:
            blocks_seen = len(response.content)
            for content_block in response.content:
                block_type = getattr(content_block, "type", "unknown")

                # Look for web_search_tool_result blocks (official API format)
                if block_type == "web_search_tool_result":
                    tool_result_blocks += 1

                    # Extract content array from the tool result
                    if hasattr(content_block, "content"):
                        search_content = content_block.content

                        if isinstance(search_content, list):
                            search_results_seen += len(search_content)
                            for result in search_content:
                                result_type = getattr(result, "type", "unknown")

                                # Look for web_search_result items
                                if result_type == "web_search_result":
                                    url = getattr(result, "url", "")
                                    title = getattr(result, "title", "")
                                    page_age = getattr(result, "page_age", "unknown")

                                    if url and title:
                                        source = {
                                            "url": url,
                                            "title": title,
                                            "domain": self._extract_domain(url),
                                            "snippet": "",  # No snippet in basic format, will try to extract from content
                                            "publishedDate": self._parse_page_age(page_age),
                                            "accessedDate": accessed_date,
                                            "relevanceToSection": section_name,
                                            "toolContext": tool_name,
                                            "searchPhase": "enhancement",
                                            "contentType": self._classify_content_type(url, title),
                                            "pageAge": page_age,
                                        }
                                        sources.append(source)

        logger.debug(
            "Extracted %d web search sources from %d blocks (%d tool result blocks, %d results) for %s",
            len(sources),
            blocks_seen,
            tool_result_blocks,
            search_results_seen,
            section_name,
        )
        return sources

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL"""
        import urllib.parse

        try:
            parsed = urllib.parse.urlparse(url)
            return parsed.netloc.lower()
        except:
            return "unknown"

    def _parse_page_age(self, page_age: str) -> str:
        """Parse page_age from web search results into a standard date format"""
        if not page_age or page_age == "unknown":
            return "unknown"

        try:
            # Try to parse the page_age string which might be in various formats
            # Examples: "April 30, 2025", "2025-04-30", etc.
            from dateutil import parser

            parsed_date = parser.parse(page_age)
            return parsed_date.strftime("%Y-%m-%d")
        except:
            # If parsing fails, return the original string or try to extract year
            year_match = _YEAR_PATTERN.search(page_age)
            if year_match:
                return year_match.group(1) + "-01-01"  # Default to January 1st
            return page_age

    def _classify_content_type(self, url: str, title: str) -> str:
        """Classify the type of content based on URL and title"""
        url_lower = url.lower()
        title_lower = title.lower()

        # Check domain patterns
        if any(domain in url_lower for domain in ["cve.mitre.org", "nvd.nist.gov"]):
            return "CVE/Vulnerability Database"
        elif any(domain in url_lower for domain in ["attack.mitre.org"]):
            return "MITRE ATT&CK Framework"
        elif any(domain in url_lower for domain in ["github.com"]):
            return "Code Repository"
        elif any(domain in url_lower for domain in ["blog", "medium.com", "substack"]):
            return "Blog Post"
        elif any(domain in url_lower for domain in ["arxiv.org", "ieee", "acm"]):
            return "Academic Paper"
        elif any(domain in url_lower for domain in ["cert", "cisa.gov", "us-cert"]):
            return "Government Advisory"
        elif any(
            domain in url_lower
            for domain in ["mandiant", "crowdstrike", "symantec", "kaspersky", "trendmicro"]
        ):
            return "Security Vendor Report"

        # Check title patterns
        if any(term in title_lower for term in ["advisory", "alert", "bulletin"]):
            return "Security Advisory"
        elif any(term in title_lower for term in ["cve-", "vulnerability"]):
            return "Vulnerability Report"
        elif any(term in title_lower for term in ["analysis", "technical", "deep dive"]):
            return "Technical Analysis"
        elif any(term in title_lower for term in ["threat", "apt", "campaign"]):
            return "Threat Intelligence Report"
        elif any(term in title_lower for term in ["detection", "yara", "sigma"]):
            return "Detection Rules"

        return "General Article"
