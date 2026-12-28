"""
CyberGuard AI — IOC Correlation Rules
============================================================================

The correlation logic: given the current event's IOCs, find recent
findings whose primary event shares indicators with the seed. When
enough indicators overlap across enough findings, produce a
correlated-activity finding.

Algorithm
---------
1. Extract IOCs from the current event (seed set).
   If empty → return None (nothing to correlate).

2. Query recent findings in the same workspace, excluding
   ioc_correlation's own findings (avoid self-correlation):
       - workspace_id = current event's workspace
       - first_seen_at >= (event_time - time_window_minutes)
       - agent_name != "ioc_correlation"
       - limit 50

3. For each candidate finding, extract IOCs from its primary event.

4. Compute overlap: candidate_iocs ∩ seed_iocs.

5. Track:
       - matched_findings: list of (finding, overlap_set)
       - shared_iocs: union of all overlap sets

6. Fire if:
       - len(shared_iocs) >= min_indicators (default 2), AND
       - len(matched_findings) >= 2 (or >= 1 plus a currently-produced
         finding for this event — the current event may not yet have
         its own finding, so this is a heuristic threshold)

The min_indicators threshold prevents correlating findings that share
only ONE indicator. Example: two findings about the same user "alice"
might not represent the same attack — alice could be doing unrelated
things. But two findings sharing alice AND 203.0.113.42 → almost
certainly one attack.

Output
------
A single finding:
    agent_name   = "ioc_correlation"
    rule_id      = "ioc_correlation.correlated_activity"
    severity     = HIGH (aggregation of the contributing findings)
    category     = CORRELATED_ACTIVITY
    dedup_hint   = sorted shared IOCs (top 5)
    event_ids    = the contributing findings' primary event ids + this event
    evidence     = contributing findings, agents, shared indicators, time range

The HIGH severity is intentional — a coordinated attack warrants
attention even if each individual component finding was MEDIUM.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_, select

from app.agents.base import AgentContext
from app.core.logging import get_logger
from app.models.enums import (
    EventSeverity,
    FindingCategory,
    FindingStatus,
)
from app.models.event import SecurityEvent
from app.models.finding import AgentFinding


logger = get_logger(__name__)


# ============================================================================
# FINDING SPEC
# ============================================================================

@dataclass(frozen=True)
class FindingSpec:
    rule_id: str
    title: str
    severity: EventSeverity
    category: FindingCategory
    confidence: float
    event_ids: list[uuid.UUID]
    evidence: dict[str, Any] = field(default_factory=dict)
    description: str | None = None
    primary_event_id: uuid.UUID | None = None
    mitre_techniques: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    dedup_hint: str | None = None

    def as_kwargs(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "confidence": self.confidence,
            "event_ids": self.event_ids,
            "evidence": self.evidence,
            "description": self.description,
            "primary_event_id": self.primary_event_id,
            "mitre_techniques": self.mitre_techniques,
            "tags": self.tags,
            "dedup_hint": self.dedup_hint,
        }


class BaseRule:
    name: str = ""

    def evaluate(self, context: AgentContext) -> FindingSpec | None:
        raise NotImplementedError


# ============================================================================
# IOC EXTRACTION
# ============================================================================

#: Fields on the SecurityEvent model that carry IOCs.
_EVENT_IOC_FIELDS = (
    "source_ip",
    "destination_ip",
    "domain",
    "url",
    "hash_md5",
    "hash_sha256",
    "username",
    "hostname",
    "email_address",
)

#: Keys inside a finding's ``evidence`` JSONB where agents commonly
#: place additional IOCs (lists of usernames, IPs, etc.).
_EVIDENCE_IOC_KEYS = (
    "source_ip",
    "source_ips",
    "ips",
    "username",
    "usernames",
    "domain",
    "domains",
    "url",
    "urls",
    "hash_sha256",
    "hashes",
    "hostname",
    "hostnames",
)


_NOISY_IOC_VALUES = frozenset({
    "n/a",
    "na",
    "none",
    "null",
    "unknown",
    "localhost",
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "-",
    "local",
})


_BOILERPLATE_DOMAINS = (
    "w3.org",
    "schema.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "purl.org",
)
_STATIC_ASSET_EXTS = (
    ".dtd",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
)


def _normalize_ioc(val: Any) -> str | None:
    """Normalize a candidate IOC string and drop noisy/boilerplate values."""
    if not isinstance(val, str):
        return None
    normalized = val.strip().lower()
    if len(normalized) < 3 or normalized in _NOISY_IOC_VALUES:
        return None
    if any(b in normalized for b in _BOILERPLATE_DOMAINS):
        return None
    base_path = normalized.split("?", 1)[0].split("#", 1)[0]
    if base_path.endswith(_STATIC_ASSET_EXTS):
        return None
    return normalized


def _is_private_or_local_ip(val: str) -> bool:
    """Return True if ``val`` parses as a private, loopback, or link-local IP."""
    try:
        ip = ipaddress.ip_address(val)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    )


def _strong_iocs(iocs: set[str]) -> set[str]:
    """Return IOCs excluding private/local IP addresses."""
    return {ioc for ioc in iocs if not _is_private_or_local_ip(ioc)}


def _extract_iocs_from_mapping(mapping: dict | None, keys: tuple[str, ...]) -> set[str]:
    """Extract normalized IOCs from a dict/JSONB mapping for the given keys."""
    if not mapping or not isinstance(mapping, dict):
        return set()
    iocs: set[str] = set()
    for key in keys:
        v = mapping.get(key)
        norm = _normalize_ioc(v)
        if norm:
            iocs.add(norm)
        elif isinstance(v, list):
            for item in v[:10]:  # cap to prevent payload amplification
                norm_item = _normalize_ioc(item)
                if norm_item:
                    iocs.add(norm_item)
    return iocs


def _extract_iocs_from_event(event: SecurityEvent | None) -> set[str]:
    """
    Return all IOC values present on an event (columns + raw_payload), normalized.
    """
    if event is None:
        return set()
    iocs: set[str] = set()
    for field in _EVENT_IOC_FIELDS:
        norm = _normalize_ioc(getattr(event, field, None))
        if norm:
            iocs.add(norm)
    raw_payload = getattr(event, "raw_payload", None)
    if isinstance(raw_payload, dict):
        iocs |= _extract_iocs_from_mapping(raw_payload, _EVENT_IOC_FIELDS + _EVIDENCE_IOC_KEYS)
    return iocs


def _extract_iocs_from_evidence(evidence: dict | None) -> set[str]:
    """
    Return additional IOCs from a finding's evidence dict.
    """
    return _extract_iocs_from_mapping(evidence, _EVIDENCE_IOC_KEYS)


def _extract_iocs_from_context(context: AgentContext) -> set[str]:
    """Extract seed IOCs from the event and any correlation_state IOCs."""
    iocs = _extract_iocs_from_event(context.event)
    extra = (context.correlation_state or {}).get("extracted_iocs")
    if isinstance(extra, (list, set, tuple)):
        for item in extra:
            norm = _normalize_ioc(item)
            if norm:
                iocs.add(norm)
    return iocs


def _event_channel_agent(event: SecurityEvent | None) -> str:
    """Map an event's category to its primary channel agent name."""
    if event is None or getattr(event, "category", None) is None:
        return "log_analysis"
    cat = getattr(event.category, "value", str(event.category)).lower()
    if cat == "email":
        return "email_analysis"
    if cat == "network":
        return "network_analysis"
    return "log_analysis"


def _candidate_findings_for_context(
    context: AgentContext,
    window_minutes: int,
    limit: int = 50,
) -> list[AgentFinding]:
    """
    Query recent non-dismissed findings in the same workspace.

    Uses both ``event_time`` and current ingestion time (``now``) so that
    historical ``.eml`` / ``.evtx`` / ``.pcap`` files uploaded together
    within the triage window still correlate.
    """
    now_utc = datetime.now(timezone.utc)
    ingest_cutoff = now_utc - timedelta(minutes=max(window_minutes, 60))
    event_time = getattr(context.event, "event_time", None) or now_utc
    if event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=timezone.utc)
    event_cutoff = event_time - timedelta(minutes=window_minutes)

    candidate_stmt = (
        select(AgentFinding)
        .where(
            AgentFinding.workspace_id == context.workspace_id,
            or_(
                AgentFinding.first_seen_at >= ingest_cutoff,
                AgentFinding.first_seen_at >= event_cutoff,
            ),
            AgentFinding.agent_name != "ioc_correlation",
            AgentFinding.status.notin_(
                (
                    FindingStatus.DISMISSED.value,
                    FindingStatus.FALSE_POSITIVE.value,
                )
            ),
        )
        .order_by(AgentFinding.first_seen_at.desc())
        .limit(limit)
    )
    return list(context.db.execute(candidate_stmt).scalars().all())


def _extract_iocs_from_finding(
    finding: AgentFinding,
    db,
) -> set[str]:
    """
    Return IOCs referenced by a finding: from its primary event AND
    from its evidence JSONB.
    """
    iocs: set[str] = set()

    # From primary event
    if finding.primary_event_id:
        event = db.get(SecurityEvent, finding.primary_event_id)
        iocs |= _extract_iocs_from_event(event)

    # From evidence
    iocs |= _extract_iocs_from_evidence(finding.evidence)

    return iocs


# ============================================================================
# CORRELATED ACTIVITY RULE
# ============================================================================

class CorrelatedActivityRule(BaseRule):
    """
    Fires when the current event's IOCs overlap with 2+ recent findings
    by 2+ distinct indicators.

    See module docstring for the algorithm.
    """
    name = "ioc_correlation.correlated_activity"

    _MAX_CANDIDATE_FINDINGS = 50
    _MAX_IOCS_TO_REPORT = 10
    _MAX_FINDINGS_IN_EVIDENCE = 20

    def __init__(
        self,
        time_window_minutes: int = 30,
        min_indicators: int = 2,
    ) -> None:
        self._window_minutes = max(1, time_window_minutes)
        self._min_indicators = max(2, min_indicators)

    def evaluate(self, context: AgentContext) -> FindingSpec | None:
        # ── Seed: the current event's IOCs (+ any agent-extracted IOCs)
        seed_iocs = _extract_iocs_from_context(context)
        if not seed_iocs:
            return None

        # ── Candidates: recent findings in this workspace
        candidates = _candidate_findings_for_context(
            context,
            window_minutes=self._window_minutes,
            limit=self._MAX_CANDIDATE_FINDINGS,
        )
        if not candidates:
            return None

        # ── Match: findings sharing IOCs with the seed
        matched: list[tuple[AgentFinding, set[str]]] = []
        shared_iocs: set[str] = set()

        for cand in candidates:
            cand_iocs = _extract_iocs_from_finding(cand, context.db)
            overlap = cand_iocs & seed_iocs
            if not overlap:
                continue
            matched.append((cand, overlap))
            shared_iocs |= overlap

        # ── Gate: need enough distinct shared IOCs (and avoid purely-LAN matches)
        if len(shared_iocs) < self._min_indicators:
            return None
        if not _strong_iocs(shared_iocs):
            return None

        # ── Gate: need enough findings. The current event may or may
        # not have its own finding yet. If it has 0 matched findings
        # but shares IOCs with the seed, we can't correlate anything.
        #
        # Threshold: 2+ matched findings OR (1 finding + multi-IOC overlap).
        # The latter case catches "one prior finding shares 2 indicators
        # with this event" — still a strong signal.
        if len(matched) < 2 and not (
            len(matched) == 1 and len(shared_iocs) >= self._min_indicators
        ):
            return None

        # ── Build the finding
        return self._build_finding(context, seed_iocs, matched, shared_iocs)

    def _build_finding(
        self,
        context: AgentContext,
        seed_iocs: set[str],
        matched: list[tuple[AgentFinding, set[str]]],
        shared_iocs: set[str],
    ) -> FindingSpec:
        """Build the correlated-activity FindingSpec."""
        contributing_findings = [f for f, _ in matched]

        # Aggregate MITRE techniques from contributing findings
        mitre_set: set[str] = set()
        for f in contributing_findings:
            for tech in (f.mitre_techniques or []):
                mitre_set.add(tech)

        # Aggregate agent names (deduplicated)
        agent_names = sorted({f.agent_name for f in contributing_findings})

        # Categories represented (deduplicated)
        category_values = sorted(
            {f.category.value for f in contributing_findings}
        )

        # Time range
        times = [f.first_seen_at for f in contributing_findings]
        if times:
            earliest = min(times)
            latest = max(times)
        else:
            earliest = context.event.event_time
            latest = context.event.event_time

        # Event IDs — union of contributing findings' primary events + the current event
        event_ids: list[uuid.UUID] = [context.event.id]
        for f in contributing_findings:
            if f.primary_event_id and f.primary_event_id not in event_ids:
                event_ids.append(f.primary_event_id)

        # Sort IOCs for a stable dedup hint. Cap to prevent giant hints.
        sorted_iocs = sorted(shared_iocs)
        dedup_hint = "|".join(sorted_iocs[:5])[:200]

        # Confidence: base on number of findings, shared IOCs, and diversity
        # of agent sources. Three different agents agreeing on 3 IOCs is
        # much stronger than two findings from the same agent.
        diversity_bonus = min(0.10, 0.03 * (len(agent_names) - 1))
        finding_bonus = min(0.10, 0.02 * (len(matched) - 1))
        ioc_bonus = min(0.10, 0.02 * (len(shared_iocs) - self._min_indicators))
        confidence = min(
            0.98,
            0.70 + diversity_bonus + finding_bonus + ioc_bonus,
        )

        # Description
        desc = (
            f"{len(matched)} finding(s) share {len(shared_iocs)} indicator(s) "
            f"from {len(agent_names)} agent(s): {', '.join(agent_names)}. "
            f"This pattern often indicates a coordinated attack spanning "
            f"multiple channels."
        )

        # Evidence
        evidence: dict[str, Any] = {
            "shared_indicators": sorted_iocs[: self._MAX_IOCS_TO_REPORT],
            "shared_indicator_count": len(shared_iocs),
            "contributing_finding_count": len(contributing_findings),
            "contributing_finding_ids": [
                str(f.id) for f in contributing_findings[: self._MAX_FINDINGS_IN_EVIDENCE]
            ],
            "contributing_agent_names": agent_names,
            "contributing_categories": category_values,
            "time_range": {
                "earliest": earliest.isoformat(),
                "latest": latest.isoformat(),
                "window_minutes": self._window_minutes,
            },
            "current_event_id": str(context.event.id),
        }

        title = (
            f"Correlated activity: {len(matched)} findings share "
            f"{len(shared_iocs)} indicators"
        )

        return FindingSpec(
            rule_id=self.name,
            title=title,
            severity=EventSeverity.HIGH,
            category=FindingCategory.CORRELATED_ACTIVITY,
            confidence=confidence,
            event_ids=event_ids,
            primary_event_id=context.event.id,
            evidence=evidence,
            description=desc,
            mitre_techniques=sorted(mitre_set)[:20],
            tags=["correlation", "cross_source"] + agent_names[:5],
            dedup_hint=dedup_hint,
        )


# ============================================================================
# KILL-CHAIN & CROSS-CHANNEL CORRELATION RULES
# ============================================================================

class KillChainCorrelationRule(BaseRule):
    """
    Correlates findings across distinct security channels (Email, Log, Network,
    Threat Intel) when they share at least 1 strong pivot indicator (domain,
    URL, hash, username, hostname, email, or external IP).
    """
    name = "ioc_correlation.kill_chain"

    _MAX_CANDIDATE_FINDINGS = 60

    def __init__(self, time_window_minutes: int = 60) -> None:
        self._window_minutes = max(5, time_window_minutes)

    def evaluate(self, context: AgentContext) -> FindingSpec | None:
        seed_iocs = _strong_iocs(_extract_iocs_from_context(context))
        if not seed_iocs:
            return None

        current_channel = _event_channel_agent(context.event)
        candidates = _candidate_findings_for_context(
            context,
            window_minutes=self._window_minutes,
            limit=self._MAX_CANDIDATE_FINDINGS,
        )
        if not candidates:
            return None

        matched: list[tuple[AgentFinding, set[str]]] = []
        shared_pivots: set[str] = set()
        other_agents: set[str] = set()

        for cand in candidates:
            cand_iocs = _strong_iocs(_extract_iocs_from_finding(cand, context.db))
            overlap = cand_iocs & seed_iocs
            if not overlap:
                continue
            matched.append((cand, overlap))
            shared_pivots |= overlap
            if cand.agent_name != current_channel:
                other_agents.add(cand.agent_name)

        # Require at least one finding from a DIFFERENT channel/agent
        if not other_agents or not shared_pivots:
            return None

        contributing = [f for f, _ in matched]
        channels = sorted({current_channel} | {f.agent_name for f in contributing})
        sorted_pivots = sorted(shared_pivots)

        mitre_set: set[str] = set()
        event_ids: list[uuid.UUID] = [context.event.id]
        attack_chain: list[dict[str, Any]] = []

        for f in sorted(contributing, key=lambda item: item.first_seen_at):
            for tech in (f.mitre_techniques or []):
                mitre_set.add(tech)
            if f.primary_event_id and f.primary_event_id not in event_ids:
                event_ids.append(f.primary_event_id)
            attack_chain.append({
                "finding_id": str(f.id),
                "event_id": str(f.primary_event_id) if f.primary_event_id else None,
                "agent_name": f.agent_name,
                "channel": _channel_label(f.agent_name),
                "title": f.title,
                "severity": f.severity.value,
                "timestamp": f.first_seen_at.isoformat(),
            })

        severity = EventSeverity.CRITICAL if len(channels) >= 3 else EventSeverity.HIGH
        confidence = min(0.98, 0.76 + 0.06 * (len(channels) - 1) + 0.03 * min(3, len(sorted_pivots)))
        dedup_hint = f"kc|{'|'.join(channels[:4])}|{'|'.join(sorted_pivots[:3])}"[:200]

        return FindingSpec(
            rule_id=self.name,
            title=f"Cross-channel attack chain ({' + '.join(_channel_label(c) for c in channels)})",
            severity=severity,
            category=FindingCategory.CORRELATED_ACTIVITY,
            confidence=confidence,
            event_ids=event_ids,
            primary_event_id=context.event.id,
            evidence={
                "rule_type": "kill_chain",
                "channels": channels,
                "channel_labels": [_channel_label(c) for c in channels],
                "shared_indicators": sorted_pivots[:10],
                "pivot_indicators": sorted_pivots[:10],
                "contributing_finding_count": len(contributing),
                "contributing_finding_ids": [str(f.id) for f in contributing[:20]],
                "contributing_agent_names": channels,
                "attack_chain": attack_chain[:15],
                "current_event_id": str(context.event.id),
            },
            description=(
                f"Correlated activity across {len(channels)} security channels "
                f"({', '.join(_channel_label(c) for c in channels)}) linked by "
                f"{', '.join(sorted_pivots[:3])}."
            ),
            mitre_techniques=sorted(mitre_set)[:20],
            tags=["correlation", "kill_chain", "cross_channel"] + channels[:4],
            dedup_hint=dedup_hint,
        )


class BruteForceToExfilRule(BaseRule):
    """
    Correlates authentication/brute-force findings (log_analysis) with
    suspicious outbound/C2 network findings (network_analysis) sharing
    the same username, hostname, or IP address.
    """
    name = "ioc_correlation.brute_force_to_exfil"

    _MAX_CANDIDATE_FINDINGS = 60

    def __init__(self, time_window_minutes: int = 60) -> None:
        self._window_minutes = max(5, time_window_minutes)

    def evaluate(self, context: AgentContext) -> FindingSpec | None:
        current_channel = _event_channel_agent(context.event)
        if current_channel not in ("log_analysis", "network_analysis"):
            return None

        seed_iocs = _extract_iocs_from_context(context)
        if not seed_iocs:
            return None

        target_agent = "network_analysis" if current_channel == "log_analysis" else "log_analysis"
        candidates = _candidate_findings_for_context(
            context,
            window_minutes=self._window_minutes,
            limit=self._MAX_CANDIDATE_FINDINGS,
        )
        matched: list[tuple[AgentFinding, set[str]]] = []
        shared_iocs: set[str] = set()

        for cand in candidates:
            if cand.agent_name != target_agent:
                continue
            cand_iocs = _extract_iocs_from_finding(cand, context.db)
            overlap = cand_iocs & seed_iocs
            if not overlap:
                continue
            matched.append((cand, overlap))
            shared_iocs |= overlap

        if not matched or not shared_iocs:
            return None

        contributing = [f for f, _ in matched]
        sorted_iocs = sorted(shared_iocs)
        event_ids: list[uuid.UUID] = [context.event.id]
        for f in contributing:
            if f.primary_event_id and f.primary_event_id not in event_ids:
                event_ids.append(f.primary_event_id)

        return FindingSpec(
            rule_id=self.name,
            title=f"Host/Identity Auth-to-Network correlation ({sorted_iocs[0]})",
            severity=EventSeverity.HIGH,
            category=FindingCategory.CORRELATED_ACTIVITY,
            confidence=0.86,
            event_ids=event_ids,
            primary_event_id=context.event.id,
            evidence={
                "rule_type": "brute_force_to_exfil",
                "channels": ["log_analysis", "network_analysis"],
                "channel_labels": ["Log & Auth", "Network"],
                "shared_indicators": sorted_iocs[:10],
                "contributing_finding_count": len(contributing),
                "contributing_finding_ids": [str(f.id) for f in contributing[:20]],
                "contributing_agent_names": ["log_analysis", "network_analysis"],
                "current_event_id": str(context.event.id),
            },
            description=(
                f"Authentication/system activity and outbound network telemetry share "
                f"indicator(s): {', '.join(sorted_iocs[:3])}."
            ),
            mitre_techniques=["T1110", "T1041"],
            tags=["correlation", "auth_to_network"],
            dedup_hint=f"b2e|{'|'.join(sorted_iocs[:3])}"[:200],
        )


def _channel_label(agent_name: str) -> str:
    return {
        "email_analysis": "Email",
        "log_analysis": "Log & Auth",
        "network_analysis": "Network",
        "threat_intelligence": "Threat Intel",
    }.get(agent_name, agent_name.replace("_", " ").title())


# ============================================================================
# EXPORTS
# ============================================================================

__all__ = [
    "FindingSpec",
    "BaseRule",
    "CorrelatedActivityRule",
    "KillChainCorrelationRule",
    "BruteForceToExfilRule",
]