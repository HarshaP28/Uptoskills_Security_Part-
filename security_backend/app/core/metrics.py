"""Prometheus metrics for security monitoring, rate limiting, and auth auditing."""
from __future__ import annotations

from prometheus_client import Counter

SECURITY_BLOCKS_TOTAL = Counter(
    "uptoskills_security_blocks_total",
    "Total blocked requests by security layer and reason",
    ["layer", "reason"],
)

AUTH_FAILURES_TOTAL = Counter(
    "uptoskills_auth_failures_total",
    "Total authentication or authorization denials",
    ["reason"],
)

RATE_LIMIT_HITS_TOTAL = Counter(
    "uptoskills_rate_limit_hits_total",
    "Total rate-limit rejections",
    ["scope"],
)

OUTPUT_REDACTIONS_TOTAL = Counter(
    "uptoskills_output_redactions_total",
    "AI response safety redactions or blocks",
    ["kind"],
)
