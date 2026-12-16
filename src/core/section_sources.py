"""Extract provider source metadata and assemble section coverage for a validation run."""

import logging
import re
from datetime import datetime
from typing import List

logger = logging.getLogger(__name__)

_DATE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(\d{4}[-/]\d{1,2}[-/]\d{1,2})\b"),
    re.compile(r"\b(\d{1,2}[-/]\d{1,2}[-/]\d{4})\b"),
    re.compile(r"\b(\w+ \d{1,2}, \d{4})\b"),
    re.compile(r"\b(\d{4})\b"),
)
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

        logger.debug(f"Extracting sources for {section_name}")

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
                        "accessedDate": datetime.now().strftime("%Y-%m-%d"),
                        "relevanceToSection": section_name,
                        "toolContext": tool_name,
                        "searchPhase": "enhancement",
                        "contentType": self._classify_content_type(url, title),
                        "pageAge": result.get("page_age", "unknown"),
                        "evidenceOrigin": result.get("origin", "web_search_call"),
                    }
                )
            logger.debug(f"Extracted {len(sources)} OpenRouter web search sources")
            return sources

        if hasattr(response, "content") and response.content:
            logger.debug(f"Found {len(response.content)} content blocks")

            for i, content_block in enumerate(response.content):
                block_type = getattr(content_block, "type", "unknown")
                logger.debug(f"Content block {i} type: {block_type}")

                # Look for web_search_tool_result blocks (official API format)
                if block_type == "web_search_tool_result":
                    logger.debug("Found web_search_tool_result block")

                    # Extract content array from the tool result
                    if hasattr(content_block, "content"):
                        search_content = content_block.content
                        logger.debug(f"Tool result content type: {type(search_content)}")

                        if isinstance(search_content, list):
                            logger.debug(f"Found {len(search_content)} search results")

                            for j, result in enumerate(search_content):
                                result_type = getattr(result, "type", "unknown")
                                logger.debug(f"Search result {j} type: {result_type}")

                                # Look for web_search_result items
                                if result_type == "web_search_result":
                                    url = getattr(result, "url", "")
                                    title = getattr(result, "title", "")
                                    page_age = getattr(result, "page_age", "unknown")

                                    logger.debug("Found a web search result candidate")

                                    if url and title:
                                        source = {
                                            "url": url,
                                            "title": title,
                                            "domain": self._extract_domain(url),
                                            "snippet": "",  # No snippet in basic format, will try to extract from content
                                            "publishedDate": self._parse_page_age(page_age),
                                            "accessedDate": datetime.now().strftime("%Y-%m-%d"),
                                            "relevanceToSection": section_name,
                                            "toolContext": tool_name,
                                            "searchPhase": "enhancement",
                                            "contentType": self._classify_content_type(url, title),
                                            "pageAge": page_age,
                                        }
                                        sources.append(source)
                                        logger.debug("Added an attested web source")

                # Also check for server_tool_use blocks that might contain search queries
                elif block_type == "server_tool_use":
                    tool_name_attr = getattr(content_block, "name", "")
                    if tool_name_attr == "web_search":
                        if hasattr(content_block, "input"):
                            logger.debug("Found web search query metadata")

        logger.debug(f"Total sources extracted for {section_name}: {len(sources)}")
        return sources

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL"""
        import urllib.parse

        try:
            parsed = urllib.parse.urlparse(url)
            return parsed.netloc.lower()
        except:
            return "unknown"

    def _extract_published_date(self, result: dict) -> str:
        """Extract published date from search result"""
        # Try various date fields
        date_fields = ["publishedDate", "date", "pubDate", "published", "datePublished"]

        for field in date_fields:
            if field in result and result[field]:
                try:
                    # Try to parse and normalize the date
                    from dateutil import parser

                    parsed_date = parser.parse(str(result[field]))
                    return parsed_date.strftime("%Y-%m-%d")
                except:
                    # If parsing fails, return as string
                    return str(result[field])[:10]  # Truncate to date portion

        # Fallback: try to extract date from snippet or title
        text = f"{result.get('title', '')} {result.get('snippet', '')}"

        for pattern in _DATE_PATTERNS:
            match = pattern.search(text)
            if match:
                try:
                    from dateutil import parser

                    parsed_date = parser.parse(match.group(1))
                    return parsed_date.strftime("%Y-%m-%d")
                except:
                    return match.group(1)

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

    def generate_comprehensive_sources_section(self) -> dict:
        """
        Generate comprehensive sources section with all captured web search sources
        organized by temporal order and content type

        Returns:
            Dictionary containing organized sources section
        """
        if not self.web_search_sources:
            return {
                "enabled": False,
                "message": "No web search sources were captured during validation",
            }

        # Remove duplicates based on URL
        unique_sources = {}
        for source in self.web_search_sources:
            url = source.get("url", "")
            if url and url not in unique_sources:
                unique_sources[url] = source
            elif url in unique_sources:
                # Merge additional context if same URL found in different sections
                existing = unique_sources[url]
                if source.get("relevanceToSection") not in existing.get("relevanceToSection", ""):
                    existing["relevanceToSection"] += f", {source.get('relevanceToSection', '')}"

        sources_list = list(unique_sources.values())

        # Sort by published date (most recent first)
        def sort_key(source):
            pub_date = source.get("publishedDate", "unknown")
            if pub_date == "unknown":
                return "0000-00-00"  # Put unknown dates at the end
            try:
                # Ensure consistent date format for sorting
                from dateutil import parser

                parsed = parser.parse(pub_date)
                return parsed.strftime("%Y-%m-%d")
            except:
                return pub_date

        sources_list.sort(key=sort_key, reverse=True)

        # Group by content type
        sources_by_type = {}
        for source in sources_list:
            content_type = source.get("contentType", "General Article")
            if content_type not in sources_by_type:
                sources_by_type[content_type] = []
            sources_by_type[content_type].append(source)

        # Group by publication year for timeline
        sources_by_year = {}
        for source in sources_list:
            pub_date = source.get("publishedDate", "unknown")
            try:
                if pub_date != "unknown":
                    year = pub_date[:4] if len(pub_date) >= 4 else "unknown"
                else:
                    year = "unknown"
            except:
                year = "unknown"

            if year not in sources_by_year:
                sources_by_year[year] = []
            sources_by_year[year].append(source)

        # Format sources for output
        formatted_sources = []
        for source in sources_list:
            formatted_source = {
                "title": source.get("title", "Unknown Title"),
                "url": source.get("url", ""),
                "domain": source.get("domain", "unknown"),
                "publishedDate": source.get("publishedDate", "unknown"),
                "accessedDate": source.get("accessedDate", ""),
                "contentType": source.get("contentType", "General Article"),
                "relevantSections": source.get("relevanceToSection", ""),
                "snippet": (
                    source.get("snippet", "")[:200] + "..."
                    if len(source.get("snippet", "")) > 200
                    else source.get("snippet", "")
                ),
                "searchContext": source.get("searchPhase", "enhancement"),
            }
            formatted_sources.append(formatted_source)

        # Generate statistics
        stats = {
            "totalSources": len(sources_list),
            "uniqueDomains": len(set(s.get("domain", "unknown") for s in sources_list)),
            "contentTypeBreakdown": {ct: len(sources) for ct, sources in sources_by_type.items()},
            "timelineCoverage": {
                "yearsSpanned": len([y for y in sources_by_year.keys() if y != "unknown"]),
                "sourcesByYear": {year: len(sources) for year, sources in sources_by_year.items()},
            },
            "topDomains": self._get_top_domains(sources_list, 10),
            "sectionCoverage": self._get_section_coverage(sources_list),
        }

        return {
            "enabled": True,
            "comprehensiveSourceAnalysis": {
                "overview": {
                    "description": f"Comprehensive analysis of {len(sources_list)} unique sources discovered during web search enhancement across all validation phases",
                    "methodology": "Sources were automatically captured during model AI web search operations, deduplicated by URL, and organized by publication date and content type",
                    "timeRange": self._get_time_range(sources_list),
                    "qualityAssessment": self._assess_source_quality(sources_list),
                },
                "statistics": stats,
                "sourcesByContentType": {
                    ct: [self._format_source_minimal(s) for s in sources]
                    for ct, sources in sources_by_type.items()
                },
                "chronologicalTimeline": {
                    year: [self._format_source_minimal(s) for s in sources]
                    for year, sources in sorted(sources_by_year.items(), reverse=True)
                },
                "allSourcesDetailed": formatted_sources,
                "researchNotes": {
                    "sourceReliability": "Sources include authoritative cybersecurity vendors, government advisories, academic papers, and technical blogs",
                    "temporalCoverage": "Sources span multiple years with focus on recent developments",
                    "domainDiversity": f'Information gathered from {stats["uniqueDomains"]} unique domains',
                    "validationPhases": "Sources collected during automated section enhancement and validation processes",
                },
            },
            "generatedAt": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "captureMethod": "Automated Web Search During Validation",
        }

    def _get_top_domains(self, sources: List[dict], limit: int = 10) -> List[dict]:
        """Get top domains by frequency"""
        domain_counts = {}
        for source in sources:
            domain = source.get("domain", "unknown")
            domain_counts[domain] = domain_counts.get(domain, 0) + 1

        sorted_domains = sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:limit]
        return [{"domain": domain, "count": count} for domain, count in sorted_domains]

    def _get_section_coverage(self, sources: List[dict]) -> dict:
        """Get coverage by section"""
        section_counts = {}
        for source in sources:
            sections = source.get("relevanceToSection", "").split(", ")
            for section in sections:
                section = section.strip()
                if section:
                    section_counts[section] = section_counts.get(section, 0) + 1

        return section_counts

    def _get_time_range(self, sources: List[dict]) -> str:
        """Get time range of sources"""
        dates = []
        for source in sources:
            pub_date = source.get("publishedDate", "unknown")
            if pub_date != "unknown":
                try:
                    from dateutil import parser

                    dates.append(parser.parse(pub_date))
                except:
                    pass

        if not dates:
            return "Unknown time range"

        dates.sort()
        earliest = dates[0].strftime("%Y-%m-%d")
        latest = dates[-1].strftime("%Y-%m-%d")

        if earliest == latest:
            return f"Single date: {earliest}"
        else:
            return f"{earliest} to {latest}"

    def _assess_source_quality(self, sources: List[dict]) -> str:
        """Assess overall source quality"""
        high_quality_domains = [
            "cve.mitre.org",
            "nvd.nist.gov",
            "attack.mitre.org",
            "cisa.gov",
            "mandiant.com",
            "crowdstrike.com",
            "fireeye.com",
            "symantec.com",
            "kaspersky.com",
            "trendmicro.com",
            "cisco.com",
            "microsoft.com",
        ]

        total_sources = len(sources)
        high_quality_count = sum(
            1
            for s in sources
            if any(domain in s.get("domain", "") for domain in high_quality_domains)
        )

        quality_ratio = high_quality_count / total_sources if total_sources > 0 else 0

        if quality_ratio >= 0.7:
            return "High quality - Majority from authoritative cybersecurity sources"
        elif quality_ratio >= 0.4:
            return "Good quality - Mix of authoritative and community sources"
        else:
            return "Mixed quality - Includes diverse source types"

    def _format_source_minimal(self, source: dict) -> dict:
        """Format source for minimal display"""
        return {
            "title": source.get("title", "Unknown Title"),
            "url": source.get("url", ""),
            "domain": source.get("domain", "unknown"),
            "publishedDate": source.get("publishedDate", "unknown"),
            "contentType": source.get("contentType", "General Article"),
        }
