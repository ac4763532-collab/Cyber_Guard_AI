"""
CyberGuard AI — Cross-Channel Correlation Endpoints
============================================================================
Exposes correlated attack chains across Email, Log & Auth, and Network
telemetry, plus an on-demand correlation sweep endpoint.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.agents.ioc_correlation.agent import run_correlation_for_event
from app.api.deps import CurrentActiveUser, DBDep
from app.models.enums import EventSeverity, FindingCategory, FindingStatus
from app.models.event import SecurityEvent
from app.models.finding import AgentFinding
from app.models.membership import OrganizationMembership
from app.models.workspace import Workspace
from app.services import workspace_service

router = APIRouter(
    prefix="/correlation",
    tags=["correlation"],
)


_CHANNEL_LABELS = {
    "email_analysis": "Email",
    "log_analysis": "Log & Auth",
    "network_analysis": "Network",
    "threat_intelligence": "Threat Intel",
}


def _accessible_workspace_ids(db: Session, user: Any) -> list[uuid.UUID]:
    ws_ids: list[uuid.UUID] = []
    personal_ws = workspace_service.create_personal_workspace(db, user)
    ws_ids.append(personal_ws.id)

    org_ids = db.execute(
        select(OrganizationMembership.organization_id).where(
            OrganizationMembership.user_id == user.id
        )
    ).scalars().all()
    if org_ids:
        org_ws_ids = db.execute(
            select(Workspace.id).where(Workspace.organization_id.in_(org_ids))
        ).scalars().all()
        for wid in org_ws_ids:
            if wid not in ws_ids:
                ws_ids.append(wid)
    return ws_ids


def _severity_risk_score(severity: EventSeverity, confidence: float) -> int:
    base = {
        EventSeverity.CRITICAL: 92,
        EventSeverity.HIGH: 80,
        EventSeverity.MEDIUM: 58,
        EventSeverity.LOW: 30,
        EventSeverity.INFO: 12,
    }.get(severity, 50)
    boost = int(round((confidence or 0.7) * 8))
    return min(100, base + boost)


from urllib.parse import urlparse


def _human_indicator(ioc: str) -> str:
    """Convert raw long URLs into short, readable domain/email labels."""
    val = (ioc or "").strip()
    if val.startswith("http://") or val.startswith("https://"):
        try:
            host = (urlparse(val).hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            if host:
                return f"{host} (link)"
        except Exception:
            pass
    return val[:48] + "..." if len(val) > 50 else val


def _dedup_human_indicators(iocs: list[str], limit: int = 5) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in iocs:
        if any(b in raw.lower() for b in ("w3.org", ".dtd", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css")):
            continue
        label = _human_indicator(raw)
        if label and label not in seen:
            seen.add(label)
            out.append(label)
        if len(out) >= limit:
            break
    return out


def _serialize_chain(db: Session, finding: AgentFinding) -> dict[str, Any]:
    ev_data = finding.evidence if isinstance(finding.evidence, dict) else {}
    shared = list(ev_data.get("shared_indicators") or ev_data.get("pivot_indicators") or [])
    agents = list(ev_data.get("contributing_agent_names") or ev_data.get("channels") or [])
    channel_labels = list(
        ev_data.get("channel_labels")
        or [_CHANNEL_LABELS.get(a, a.replace("_", " ").title()) for a in agents]
    )

    timeline = list(ev_data.get("attack_chain") or [])
    if not timeline:
        contrib_ids = ev_data.get("contributing_finding_ids") or []
        parsed_ids: list[uuid.UUID] = []
        for raw_id in contrib_ids[:20]:
            try:
                parsed_ids.append(uuid.UUID(str(raw_id)))
            except ValueError:
                continue
        if parsed_ids:
            contrib_rows = db.execute(
                select(AgentFinding)
                .where(AgentFinding.id.in_(parsed_ids))
                .order_by(AgentFinding.first_seen_at.asc())
            ).scalars().all()
            for cf in contrib_rows:
                timeline.append({
                    "finding_id": str(cf.id),
                    "event_id": str(cf.primary_event_id) if cf.primary_event_id else None,
                    "agent_name": cf.agent_name,
                    "channel": _CHANNEL_LABELS.get(cf.agent_name, cf.agent_name),
                    "title": cf.title,
                    "severity": cf.severity.value,
                    "timestamp": cf.first_seen_at.isoformat(),
                })

    channels_text = " and ".join(channel_labels) if channel_labels else "multiple security checks"
    readable_pivots = _dedup_human_indicators(shared, limit=3)
    pivots_text = ", ".join(readable_pivots) if readable_pivots else "the same suspicious source"
    linked_count = int(ev_data.get("contributing_finding_count") or len(timeline))

    plain_title = f"Connected Threat Across {channels_text}"
    plain_summary = (
        f"CyberGuard AI found {linked_count or 'multiple'} related security alert(s) across "
        f"{channels_text} involving {pivots_text}. Because multiple checks flagged the same "
        f"source, you should review these alerts and avoid clicking links from this sender."
    )

    return {
        "id": str(finding.id),
        "workspace_id": str(finding.workspace_id),
        "rule_id": finding.rule_id,
        "title": finding.title,
        "plain_title": plain_title,
        "description": finding.description,
        "plain_summary": plain_summary,
        "severity": finding.severity.value,
        "confidence": round(float(finding.confidence or 0.75) * 100, 1),
        "risk_score": _severity_risk_score(finding.severity, float(finding.confidence or 0.75)),
        "status": finding.status.value,
        "shared_indicators": shared,
        "display_indicators": _dedup_human_indicators(shared, limit=6),
        "channels": agents,
        "channel_labels": channel_labels,
        "mitre_techniques": list(finding.mitre_techniques or []),
        "contributing_finding_count": linked_count,
        "timeline": timeline,
        "first_seen_at": finding.first_seen_at.isoformat(),
        "last_seen_at": finding.last_seen_at.isoformat(),
    }


@router.get("/chains", summary="List correlated attack chains")
def list_correlated_chains(
    db: DBDep,
    current_user: CurrentActiveUser,
    limit: int = Query(25, ge=1, le=100),
) -> dict[str, Any]:
    ws_ids = _accessible_workspace_ids(db, current_user)
    rows = db.execute(
        select(AgentFinding)
        .where(
            AgentFinding.workspace_id.in_(ws_ids),
            AgentFinding.agent_name == "ioc_correlation",
            AgentFinding.status.notin_(
                (FindingStatus.DISMISSED.value, FindingStatus.FALSE_POSITIVE.value)
            ),
        )
        .order_by(desc(AgentFinding.last_seen_at))
        .limit(limit)
    ).scalars().all()

    chains = [_serialize_chain(db, row) for row in rows]
    return {
        "total": len(chains),
        "chains": chains,
    }


@router.post("/run", summary="Run on-demand cross-channel correlation sweep")
def run_correlation_sweep(
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    ws_ids = _accessible_workspace_ids(db, current_user)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)

    recent_events = db.execute(
        select(SecurityEvent)
        .where(
            SecurityEvent.workspace_id.in_(ws_ids),
            SecurityEvent.received_at >= cutoff,
        )
        .order_by(desc(SecurityEvent.received_at))
        .limit(60)
    ).scalars().all()

    new_findings: list[AgentFinding] = []
    for ev in recent_events:
        res = run_correlation_for_event(db, ev)
        if res and res.findings:
            for cf in res.findings:
                cf.workspace_id = ev.workspace_id
                cf.primary_event_id = ev.id
                db.add(cf)
                new_findings.append(cf)

    db.commit()

    all_rows = db.execute(
        select(AgentFinding)
        .where(
            AgentFinding.workspace_id.in_(ws_ids),
            AgentFinding.agent_name == "ioc_correlation",
            AgentFinding.status.notin_(
                (FindingStatus.DISMISSED.value, FindingStatus.FALSE_POSITIVE.value)
            ),
        )
        .order_by(desc(AgentFinding.last_seen_at))
        .limit(25)
    ).scalars().all()

    return {
        "events_scanned": len(recent_events),
        "new_chains": len(new_findings),
        "chains": [_serialize_chain(db, row) for row in all_rows],
    }
