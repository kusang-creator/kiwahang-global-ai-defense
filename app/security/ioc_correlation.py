import re

from app.database.database import get_connection
from app.database.iocs import normalize_ioc


URL_PATTERN = re.compile(
    r"https?://[^\s<>'\"]+",
    re.IGNORECASE,
)

HASH_PATTERN = re.compile(
    r"(?<![a-fA-F0-9])(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})(?![a-fA-F0-9])",
    re.IGNORECASE,
)

IPV4_PATTERN = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
)

IPV6_PATTERN = re.compile(
    r"(?<![\w:])[0-9A-Fa-f:]{2,}(?![\w:])"
)

DOMAIN_PATTERN = re.compile(
    r"(?<![@\w-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?![\w-])",
    re.IGNORECASE,
)


def extract_indicators(text):
    """Extract possible URLs, hashes, IPs and domains from text."""
    if not isinstance(text, str) or not text:
        return []

    found = set()

    def add_indicator(ioc_type, value):
        value = value.rstrip(".,;:!?)]}")
        try:
            normalized = normalize_ioc(ioc_type, value)
            found.add((ioc_type, normalized))
        except (ValueError, TypeError):
            pass

    # URLs first, so their complete values are preserved.
    for match in URL_PATTERN.findall(text):
        add_indicator("url", match)

    for match in HASH_PATTERN.findall(text):
        add_indicator("hash", match)

    # Do not extract an IP substring from CIDR notation.
    cidr_spans = [
        match.span()
        for match in re.finditer(
            r"(?<![\w.])(?:[0-9A-Fa-f:.]+)/\d{1,3}(?!\w)",
            text,
        )
    ]

    def overlaps_cidr(start, end):
        return any(start < cidr_end and end > cidr_start
                   for cidr_start, cidr_end in cidr_spans)

    for match in IPV6_PATTERN.finditer(text):
        if not overlaps_cidr(*match.span()):
            add_indicator("ip", match.group())

    for match in IPV4_PATTERN.finditer(text):
        if not overlaps_cidr(*match.span()):
            add_indicator("ip", match.group())

    for match in DOMAIN_PATTERN.findall(text):
        add_indicator("domain", match)

    return [
        {"ioc_type": ioc_type, "ioc_value": value}
        for ioc_type, value in sorted(found)
    ]


def correlate_event(event):
    """
    Compare indicators found in an event with active stored IOCs.
    This function reports matches only; it does not change event risk.
    """
    if not isinstance(event, dict):
        raise TypeError("event must be a dictionary")

    searchable_text = " ".join(
        str(event.get(field) or "")
        for field in ("event_type", "source", "description")
    )

    indicators = extract_indicators(searchable_text)
    matches = []

    if not indicators:
        return {
            "indicators_found": [],
            "matches": [],
            "match_count": 0,
        }

    connection = get_connection()

    try:
        for indicator in indicators:
            row = connection.execute(
                """
                SELECT id, ioc_type, ioc_value, source,
                       confidence, is_active
                FROM threat_iocs
                WHERE ioc_type = ?
                  AND ioc_value = ?
                  AND is_active = 1
                """,
                (
                    indicator["ioc_type"],
                    indicator["ioc_value"],
                ),
            ).fetchone()

            if row is not None:
                matches.append(dict(row))

    finally:
        connection.close()

    return {
        "indicators_found": indicators,
        "matches": matches,
        "match_count": len(matches),
    }
