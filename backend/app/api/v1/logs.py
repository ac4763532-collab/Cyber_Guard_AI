"""
CyberGuard AI — Log Monitoring Endpoints
============================================================================
Provides normalized log telemetry summaries across Windows Event Logs,
Linux syslog/journald, SSH authentication logs, and database audit logs.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import CurrentActiveUser, DBDep
from app.core.logging import get_logger
from app.models.enums import EventCategory, EventSeverity, SourceType
from app.models.event import SecurityEvent
from app.models.source import SecuritySource
from app.models.user import User
from app.models.workspace import Workspace
from app.services import windows_event_explainer, workspace_service

logger = get_logger(__name__)

router = APIRouter(
    prefix="/logs",
    tags=["logs"],
)


def _get_user_workspace(db: Session, user: User) -> Workspace:
    return workspace_service.create_personal_workspace(db, user)


class LogSummaryResponse(BaseModel):
    total_sources: int
    failed_logins_24h: int
    privilege_escalations_24h: int
    anomalous_events: int
    events: List[dict[str, Any]]
    active_apps: List[dict[str, Any]] = Field(default_factory=list)
    message: Optional[str] = None


@router.get("/summary", response_model=LogSummaryResponse, summary="Get normalized log monitoring telemetry summary")
def get_log_summary(
    db: DBDep,
    current_user: CurrentActiveUser,
) -> LogSummaryResponse:
    workspace = _get_user_workspace(db, current_user)
    now = datetime.now(timezone.utc)
    since_24h = now - timedelta(hours=24)

    # Count distinct log sources (Windows, Linux, database, web_app)
    sources_count = db.execute(
        select(func.count(SecuritySource.id))
        .where(
            SecuritySource.workspace_id == workspace.id,
            SecuritySource.source_type.in_([
                SourceType.WINDOWS,
                SourceType.LINUX,
                SourceType.DATABASE,
                SourceType.WEB_APP,
            ]),
        )
    ).scalar() or 0

    failed_logins = db.execute(
        select(func.count(SecurityEvent.id))
        .where(
            SecurityEvent.workspace_id == workspace.id,
            SecurityEvent.event_time >= since_24h,
            or_(
                SecurityEvent.event_type.ilike("%failed%"),
                SecurityEvent.outcome == "failure",
            ),
        )
    ).scalar() or 0

    priv_escalations = db.execute(
        select(func.count(SecurityEvent.id))
        .where(
            SecurityEvent.workspace_id == workspace.id,
            SecurityEvent.event_time >= since_24h,
            or_(
                SecurityEvent.event_type.ilike("%privilege%"),
                SecurityEvent.category == EventCategory.AUTHORIZATION,
            ),
        )
    ).scalar() or 0

    log_categories = [
        EventCategory.AUTHENTICATION,
        EventCategory.PROCESS,
        EventCategory.FILE,
        EventCategory.SYSTEM,
        EventCategory.AUTHORIZATION,
        EventCategory.OTHER,
    ]

    anomalies = db.execute(
        select(func.count(SecurityEvent.id))
        .where(
            SecurityEvent.workspace_id == workspace.id,
            SecurityEvent.category.in_(log_categories),
            SecurityEvent.event_time >= since_24h,
            SecurityEvent.severity.in_([EventSeverity.HIGH, EventSeverity.CRITICAL]),
        )
    ).scalar() or 0

    recent_events = list(
        db.execute(
            select(SecurityEvent)
            .where(
                SecurityEvent.workspace_id == workspace.id,
                SecurityEvent.category.in_(log_categories),
            )
            .order_by(SecurityEvent.received_at.desc())
            .limit(150)
        ).scalars().all()
    )

    ev_list = []
    seen_benign_keys: set[str] = set()

    for ev in recent_events:
        summary_info = windows_event_explainer.get_friendly_event_summary(
            event_type=ev.event_type,
            raw_payload=ev.raw_payload,
            username=ev.username,
            hostname=ev.hostname,
            process_name=ev.process_name,
            category=ev.category.value if hasattr(ev.category, "value") else str(ev.category),
        )

        sev_val = ev.severity.value if hasattr(ev.severity, "value") else str(ev.severity)
        is_threat = sev_val in ("high", "critical", "medium")

        # Noise reduction: Deduplicate ONLY repetitive background daemon polling (e.g. svchost)
        # NEVER deduplicate lifecycle actions like Locked, Unlocked, Wrong Password, App Opened/Closed, Installed, Removed
        badge = str(summary_info.get("badge_label") or "")
        is_lifecycle_milestone = any(x in badge for x in ["Locked", "Unlocked", "Wrong Password", "Opened", "Closed", "Installed", "Removed", "Defender", "Firewall"])

        proc_tag = summary_info.get("process_display") or ev.process_name or summary_info.get("event_id") or "sys"
        benign_key = f"{ev.hostname}|{proc_tag}|{summary_info['title']}"
        if not is_threat and not is_lifecycle_milestone and benign_key in seen_benign_keys:
            continue
        if not is_threat and not is_lifecycle_milestone:
            seen_benign_keys.add(benign_key)

        ev_list.append({
            "id": str(ev.id),
            "timestamp": ev.received_at.isoformat(),
            "source": summary_info["friendly_source"],
            "event_type": ev.event_type,
            "title": summary_info["title"],
            "event_id": summary_info["event_id"],
            "plain_english": summary_info["plain_english"],
            "category_label": summary_info["category_label"],
            "process_display": summary_info["process_display"],
            "app_type": summary_info.get("app_type", "desktop_app"),
            "app_icon": summary_info.get("app_icon", "💻"),
            "folder_desc": summary_info.get("folder_desc", ""),
            "badge_label": summary_info["badge_label"],
            "severity": sev_val,
            "details": summary_info["friendly_details"],
            "hostname": ev.hostname,
            "username": ev.username,
        })

    msg = None
    if sources_count == 0 and len(ev_list) == 0:
        msg = "No log source is currently reporting events."

    threat_in_feed = sum(1 for e in ev_list if e.get("severity") in ("high", "critical"))
    reported_anomalies = max(anomalies, threat_in_feed)

    # Compute currently active desktop apps from recent lifecycle telemetry
    active_apps_dict: dict[str, dict[str, Any]] = {}
    for ev_item in reversed(ev_list):
        p_name = ev_item.get("process_display")
        app_type = ev_item.get("app_type", "desktop_app")
        badge = str(ev_item.get("badge_label") or "")
        if app_type == "desktop_app" and p_name:
            if "Closed" in badge:
                active_apps_dict.pop(p_name, None)
            else:
                active_apps_dict[p_name] = {
                    "name": p_name,
                    "icon": ev_item.get("app_icon", "💻"),
                    "status": "Running",
                    "opened_at": ev_item.get("timestamp"),
                }

    return LogSummaryResponse(
        total_sources=sources_count,
        failed_logins_24h=failed_logins,
        privilege_escalations_24h=priv_escalations,
        anomalous_events=reported_anomalies,
        events=ev_list,
        active_apps=list(active_apps_dict.values()),
        message=msg,
    )


@router.get("/events", summary="List raw and normalized log events")
def list_log_events(
    db: DBDep,
    current_user: CurrentActiveUser,
    limit: int = Query(50, ge=1, le=200),
    severity: Optional[str] = None,
) -> List[dict[str, Any]]:
    workspace = _get_user_workspace(db, current_user)

    query = select(SecurityEvent).where(
        SecurityEvent.workspace_id == workspace.id,
    )
    if severity:
        query = query.where(SecurityEvent.severity == severity.upper())

    events = list(
        db.execute(
            query.order_by(SecurityEvent.received_at.desc()).limit(limit)
        ).scalars().all()
    )

    res_list = []
    for e in events:
        summary_info = windows_event_explainer.get_friendly_event_summary(
            event_type=e.event_type,
            raw_payload=e.raw_payload,
            username=e.username,
            hostname=e.hostname,
            process_name=e.process_name,
            category=e.category.value if hasattr(e.category, "value") else str(e.category),
        )
        res_list.append({
            "id": str(e.id),
            "event_time": e.event_time.isoformat(),
            "received_at": e.received_at.isoformat(),
            "severity": e.severity.value,
            "category": e.category.value,
            "event_type": e.event_type,
            "title": summary_info["title"],
            "event_id": summary_info["event_id"],
            "badge_label": summary_info["badge_label"],
            "plain_english": summary_info["plain_english"],
            "category_label": summary_info["category_label"],
            "process_display": summary_info["process_display"],
            "action": e.action,
            "outcome": e.outcome,
            "username": e.username,
            "hostname": e.hostname,
            "source_ip": e.source_ip,
            "process_name": summary_info["process_display"] or e.process_name,
        })
    return res_list


def decode_uploaded_text(raw_bytes: bytes, filename: str = "") -> tuple[str, str]:
    """Decode uploaded log/flow bytes, unpacking .zip/.gz and stripping NUL bytes for Postgres."""
    lower_name = (filename or "").lower()

    if raw_bytes.startswith(b"PK\x03\x04") or lower_name.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                members = [
                    m for m in zf.namelist()
                    if not m.endswith("/") and "__MACOSX" not in m
                ]
                if not members:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="The uploaded ZIP archive is empty.",
                    )
                preferred = next(
                    (m for m in members if m.lower().endswith((".csv", ".json", ".log", ".txt"))),
                    members[0],
                )
                raw_bytes = zf.read(preferred)
                filename = preferred
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Could not read ZIP archive: {exc}",
            ) from exc
    elif raw_bytes.startswith(b"\x1f\x8b") or lower_name.endswith(".gz"):
        try:
            raw_bytes = gzip.decompress(raw_bytes)
            if filename.lower().endswith(".gz"):
                filename = filename[:-3]
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Could not decompress GZIP file: {exc}",
            ) from exc

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw_bytes.decode("utf-16", errors="replace")
    else:
        text = raw_bytes.decode("utf-8", errors="replace")

    return text.replace("\x00", ""), filename


def _parse_log_entries(text: str, filename: str = "") -> list[dict[str, Any]]:
    """Parse uploaded log text (JSON, CSV, or plain log lines) into normalized dicts."""
    stripped = text.strip()
    if not stripped:
        return []

    lower_name = filename.lower()

    # 1. Try JSON (array or single object)
    if lower_name.endswith(".json") or stripped.startswith("[") or stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return [parsed]
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)][:150]
        except Exception:
            pass

    # 2. Try CSV
    if lower_name.endswith(".csv"):
        try:
            reader = csv.DictReader(io.StringIO(stripped))
            rows: list[dict[str, Any]] = []
            for row in reader:
                if any(row.values()):
                    rows.append(dict(row))
                    if len(rows) >= 150:
                        break
            if rows:
                return rows
        except Exception:
            pass

    # 3. Fallback: line-by-line (supports JSONL or plain text syslog/auth/Windows lines)
    entries: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    entries.append(obj)
                    if len(entries) >= 150:
                        break
                    continue
            except Exception:
                pass
        entries.append({"message": line})
        if len(entries) >= 150:
            break
    return entries


@router.post("/upload", status_code=status.HTTP_201_CREATED, summary="Manually upload log file or raw log lines for analysis")
async def upload_logs(
    db: DBDep,
    current_user: CurrentActiveUser,
    file: Optional[UploadFile] = File(None),
    raw_logs: Optional[str] = Form(None),
) -> dict[str, Any]:
    content = ""
    filename = ""
    if file is not None:
        raw_bytes = await file.read()
        content, filename = decode_uploaded_text(raw_bytes, file.filename or "")
    elif raw_logs:
        content = raw_logs.replace("\x00", "")

    entries = _parse_log_entries(content, filename)
    if not entries:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No valid log entries found. Upload a .log, .txt, .json, or .csv file, or paste log lines.",
        )

    workspace = _get_user_workspace(db, current_user)

    from app.agents.base import AgentContext
    from app.agents.log_analysis import LogAnalysisAgent

    agent = LogAnalysisAgent(config={})
    now = datetime.now(timezone.utc)
    events: list[SecurityEvent] = []
    flagged = 0

    for idx, entry in enumerate(entries[:150]):
        msg = str(entry.get("message") or entry.get("raw") or entry.get("log") or json.dumps(entry))
        msg_lower = msg.lower()

        event_type = str(entry.get("event_type") or (
            "failed_login" if any(k in msg_lower for k in ["failed password", "invalid user", "authentication failure", "4625", "failed login"]) else
            "privilege_escalation" if any(k in msg_lower for k in ["sudo", "privilege", "4672", "root", "admin"]) else
            "manual_log_entry"
        ))
        outcome = str(entry.get("outcome") or ("failure" if "fail" in msg_lower or "denied" in msg_lower or "error" in msg_lower else "success"))
        severity_str = str(entry.get("severity") or ("HIGH" if "critical" in msg_lower or "sudo" in msg_lower else "MEDIUM" if "fail" in msg_lower or "error" in msg_lower else "INFO")).upper()
        try:
            severity = EventSeverity(severity_str)
        except Exception:
            severity = EventSeverity.INFO

        fp_raw = f"manual-log|{workspace.id}|{now.isoformat()}|{idx}|{msg[:120]}"
        fp = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()

        events.append(SecurityEvent(
            workspace_id=workspace.id,
            source_id=None,
            event_time=now,
            severity=severity,
            category=EventCategory.AUTHENTICATION if "login" in event_type or "auth" in msg_lower else EventCategory.PROCESS,
            event_type=event_type,
            action=str(entry.get("action") or "log_ingest"),
            outcome=outcome,
            fingerprint=fp,
            username=entry.get("username") or entry.get("user"),
            hostname=entry.get("hostname") or entry.get("host") or "manual-upload",
            source_ip=entry.get("source_ip") or entry.get("ip"),
            process_name=entry.get("process_name") or entry.get("process"),
            raw_payload={"message": msg, **entry},
            normalized_payload={"source": "manual_upload", "filename": filename or "pasted_logs"},
        ))

    db.add_all(events)
    db.flush()

    for event in events:
        ctx = AgentContext(db=db, event=event, source=None, workspace_id=workspace.id)
        res = agent.process(ctx)
        if res.findings:
            flagged += 1
            for f in res.findings:
                f.workspace_id = workspace.id
                db.add(f)

    ingested = len(events)
    db.commit()
    return {
        "status": "ok",
        "ingested": ingested,
        "flagged": flagged,
        "message": f"Analyzed {ingested} log entries ({flagged} flagged).",
    }
