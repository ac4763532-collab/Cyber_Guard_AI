"""
CyberGuard AI — Log Monitoring Endpoints
============================================================================
Provides normalized log telemetry summaries across Windows Event Logs,
Linux syslog/journald, SSH authentication logs, and database audit logs.
"""

from __future__ import annotations

import base64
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
                    (m for m in members if m.lower().endswith((".evtx", ".pcap", ".pcapng", ".csv", ".json", ".log", ".txt"))),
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


def _parse_evtx_bytes(raw_bytes: bytes, max_records: int = 150) -> list[dict[str, Any]]:
    """Parse Windows Event Log (.evtx) binary bytes into normalized log dicts."""
    import tempfile
    import xml.etree.ElementTree as ET
    from pathlib import Path

    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="EVTX parser dependency (python-evtx) is not installed on the server.",
        ) from exc

    entries: list[dict[str, Any]] = []
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tf:
            tf.write(raw_bytes)
            tmp_path = Path(tf.name)

        suspicious_entries: list[dict[str, Any]] = []
        benign_entries: list[dict[str, Any]] = []
        scanned = 0
        with Evtx(str(tmp_path)) as log:
            for record in log.records():
                scanned += 1
                if scanned > 2000:
                    break
                try:
                    xml_str = record.xml().replace("\x00", "")
                    root = ET.fromstring(xml_str)
                    ns = ""
                    if root.tag.startswith("{"):
                        ns = root.tag.split("}")[0] + "}"

                    sys_el = root.find(f"{ns}System")
                    event_id = sys_el.findtext(f"{ns}EventID") if sys_el is not None else None
                    computer = sys_el.findtext(f"{ns}Computer") if sys_el is not None else None
                    channel = sys_el.findtext(f"{ns}Channel") if sys_el is not None else None
                    level_raw = sys_el.findtext(f"{ns}Level") if sys_el is not None else None
                    time_el = sys_el.find(f"{ns}TimeCreated") if sys_el is not None else None
                    timestamp = time_el.attrib.get("SystemTime") if time_el is not None else None

                    event_data: dict[str, str] = {}
                    ed_el = root.find(f"{ns}EventData")
                    if ed_el is not None:
                        for data_el in ed_el.findall(f"{ns}Data"):
                            key = data_el.attrib.get("Name") or "Data"
                            val = (data_el.text or "").replace("\x00", "").strip()
                            if val:
                                event_data[key] = val

                    # Also extract <UserData> child elements (e.g. Event 1102 LogFileCleared)
                    ud_el = root.find(f"{ns}UserData")
                    if ud_el is not None:
                        for elem in ud_el.iter():
                            tag_name = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                            val = (elem.text or "").replace("\x00", "").strip()
                            if val and tag_name != "UserData":
                                event_data[tag_name] = val

                    # Also capture System/Security UserID SID if present
                    sec_el = sys_el.find(f"{ns}Security") if sys_el is not None else None
                    if sec_el is not None and sec_el.attrib.get("UserID") and "SubjectUserSid" not in event_data:
                        event_data["SubjectUserSid"] = sec_el.attrib["UserID"]

                    username = (
                        event_data.get("TargetUserName")
                        or event_data.get("SubjectUserName")
                        or event_data.get("User")
                    )
                    source_ip = event_data.get("IpAddress") or event_data.get("SourceAddress")
                    process_name = event_data.get("NewProcessName") or event_data.get("ProcessName")
                    command_line = event_data.get("CommandLine")

                    sev = "info"
                    combined_evtx_text = " ".join(
                        [str(event_id or ""), str(channel or ""), str(process_name or ""), str(command_line or ""), " ".join(event_data.values())]
                    ).lower()
                    high_kw = (
                        "mimikatz", "lsass", "sekurlsa", "procdump", "vssadmin delete", "wevtutil cl",
                        "-enc", "-encodedcommand", "frombase64string", "invoke-expression", "downloadstring",
                        "powershell", "cmd.exe /c", "certutil", "mshta", "bitsadmin", "rundll32", "regsvr32",
                        "net localgroup administrators", "schtasks /create", "sc create", "ransom", "beacon",
                    )
                    if (
                        level_raw in ("1", "2")
                        or event_id in ("4625", "4672", "1102", "4697", "4698", "4720", "4732", "7045", "8", "10")
                        or any(k in combined_evtx_text for k in high_kw)
                    ):
                        sev = "critical" if (event_id in ("1102",) or any(k in combined_evtx_text for k in ("mimikatz", "sekurlsa", "vssadmin delete", "wevtutil cl", "ransom"))) else "high"
                    elif level_raw == "3" or event_id in ("4648", "4688", "4104", "4699", "4702", "1", "3", "11", "12", "13"):
                        sev = "medium"

                    summary_parts = [f"EventID={event_id or 'unknown'}"]
                    if channel:
                        summary_parts.append(f"Channel={channel}")
                    if username:
                        summary_parts.append(f"User={username}")
                    if source_ip:
                        summary_parts.append(f"IP={source_ip}")
                    if process_name:
                        summary_parts.append(f"Process={process_name}")
                    if command_line:
                        summary_parts.append(f"Cmd={command_line[:180]}")

                    item = {
                        **event_data,
                        "EventID": event_id,
                        "Channel": channel,
                        "event_id": event_id,
                        "event_type": (
                            "failed_login" if event_id == "4625" else
                            "privilege_escalation" if event_id in ("4672", "4673") else
                            "process_creation" if event_id == "4688" else
                            f"windows_event_{event_id}" if event_id else "windows_evtx"
                        ),
                        "hostname": computer or "windows-host",
                        "username": username,
                        "source_ip": source_ip,
                        "process_name": process_name,
                        "severity": sev,
                        "timestamp": timestamp,
                        "channel": channel,
                        "message": " | ".join(summary_parts),
                        "event_data": event_data,
                    }
                    if sev in ("critical", "high", "medium"):
                        suspicious_entries.append(item)
                    elif len(benign_entries) < max_records:
                        benign_entries.append(item)
                    if len(suspicious_entries) >= max_records:
                        break
                except Exception:
                    continue
        entries = (suspicious_entries + benign_entries)[:max_records]
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Could not parse .evtx file: {exc}",
        ) from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    return entries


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
    entries: list[dict[str, Any]] = []
    raw_bytes_for_storage: Optional[bytes] = None
    orig_filename = ""
    if file is not None:
        raw_bytes = await file.read()
        raw_bytes_for_storage = raw_bytes
        filename = file.filename or ""
        orig_filename = filename
        if raw_bytes.startswith(b"ElfFile") or filename.lower().endswith(".evtx"):
            entries = _parse_evtx_bytes(raw_bytes)
        else:
            content, filename = decode_uploaded_text(raw_bytes, filename)
            if filename.lower().endswith(".evtx"):
                # Re-read raw bytes from zip if an .evtx was nested inside a .zip
                import zipfile
                if raw_bytes.startswith(b"PK\x03\x04"):
                    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                        evtx_bytes = zf.read(filename)
                        raw_bytes_for_storage = evtx_bytes
                        orig_filename = filename
                        entries = _parse_evtx_bytes(evtx_bytes)
            else:
                entries = _parse_log_entries(content, filename)
    elif raw_logs:
        content = raw_logs.replace("\x00", "")
        raw_bytes_for_storage = content.encode("utf-8")
        orig_filename = "pasted_logs.log"
        entries = _parse_log_entries(content, filename)

    if not entries:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No valid log entries found. Upload a .evtx, .log, .txt, .json, .csv, or .zip file, or paste log lines.",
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
        computed_sev_str = (
            "critical" if any(k in msg_lower for k in [
                "critical", "mimikatz", "sekurlsa", "lsass", "procdump",
                "vssadmin delete", "wevtutil cl", "clear-eventlog", "ransom",
                "reverse shell", "meterpreter", "1102",
            ]) else
            "high" if any(k in msg_lower for k in [
                "sudo", "powershell", "-enc", "-encodedcommand", "4625", "4672",
                "4697", "4698", "4720", "4732", "7045", "failed password",
                "invalid user", "authentication failure", "certutil", "mshta",
                "rundll32", "regsvr32", "bitsadmin", "privilege", "brute force",
                "bruteforce", "sql injection", "sqli", "union select", "xss",
                "cobalt", "beacon", "exfiltration", "port scan", "nmap",
                "sqlmap", "hydra", "exploit", "malware", "trojan", "backdoor",
                "rootkit", "keylogger", "unauthorized", "schtasks", "sc create",
                "net localgroup", "net user", "whoami",
            ]) else
            "medium" if any(k in msg_lower for k in [
                "fail", "error", "denied", "warning", "suspicious",
                "4688", "4104", "4768", "4769", "4776", "5140", "5145",
            ]) else
            "info"
        )
        entry_sev_str = str(entry.get("severity") or "info").strip().lower()
        sev_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        best_sev_str = (
            computed_sev_str
            if sev_order.get(computed_sev_str, 0) >= sev_order.get(entry_sev_str, 0)
            else entry_sev_str
        )
        try:
            severity = EventSeverity(best_sev_str)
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

    if events:
        root_id = str(events[0].id)
        stored_name = orig_filename or filename or "pasted_logs.log"
        b64_payload = (
            base64.b64encode(raw_bytes_for_storage).decode("ascii")
            if raw_bytes_for_storage and len(raw_bytes_for_storage) <= 4_000_000
            else None
        )
        for idx_ev, ev_obj in enumerate(events):
            norm_p = dict(ev_obj.normalized_payload or {})
            norm_p["batch_root_id"] = root_id
            norm_p["uploaded_filename"] = stored_name
            if idx_ev == 0 and b64_payload:
                norm_p["uploaded_file_b64"] = b64_payload
            ev_obj.normalized_payload = norm_p

    sev_rank = {
        EventSeverity.INFO: 0,
        EventSeverity.LOW: 1,
        EventSeverity.MEDIUM: 2,
        EventSeverity.HIGH: 3,
        EventSeverity.CRITICAL: 4,
    }
    for event in events:
        ctx = AgentContext(db=db, event=event, source=None, workspace_id=workspace.id)
        res = agent.process(ctx)
        if res.findings:
            flagged += 1
            for f in res.findings:
                f.workspace_id = workspace.id
                db.add(f)
                if sev_rank.get(f.severity, 0) > sev_rank.get(event.severity, 0):
                    event.severity = f.severity
        elif event.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL):
            flagged += 1

    db.flush()
    try:
        from app.agents.ioc_correlation.agent import run_correlation_for_event
        corr_candidates = [e for e in events if sev_rank.get(e.severity, 0) >= 1][:15]
        for ev_corr in corr_candidates:
            corr_res = run_correlation_for_event(db, ev_corr)
            if corr_res:
                for cf in corr_res.findings:
                    cf.workspace_id = workspace.id
                    cf.primary_event_id = ev_corr.id
                    db.add(cf)
    except Exception:
        pass

    ingested = len(events)
    db.commit()
    return {
        "status": "ok",
        "ingested": ingested,
        "flagged": flagged,
        "message": f"Analyzed {ingested} log entries ({flagged} flagged).",
    }


def _authorize_and_build_log_file(
    event_id: uuid.UUID,
    db: Session,
    current_user: User,
) -> tuple[SecurityEvent, bytes, str, str]:
    from app.models.direct_message import DirectMessage
    from app.models.workspace import Workspace

    ev = db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id)).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Log event not found.")

    workspace = db.execute(select(Workspace).where(Workspace.id == ev.workspace_id)).scalar_one_or_none()
    is_owner = workspace is not None and workspace.owner_id == current_user.id
    is_admin = str(current_user.role).lower() == "admin"

    is_shared_via_dm = False
    if not (is_owner or is_admin):
        shared_msg = db.execute(
            select(DirectMessage.id).where(
                or_(
                    DirectMessage.recipient_id == current_user.id,
                    DirectMessage.sender_id == current_user.id,
                ),
                DirectMessage.body.contains(str(event_id)),
            ).limit(1)
        ).scalar_one_or_none()
        is_shared_via_dm = shared_msg is not None

    if not (is_owner or is_admin or is_shared_via_dm):
        raise HTTPException(status_code=403, detail="Not authorized to access this log file.")

    norm = ev.normalized_payload or {}
    file_b64 = norm.get("uploaded_file_b64")
    filename = norm.get("uploaded_filename") or norm.get("filename") or ""

    if not file_b64 and norm.get("batch_root_id"):
        try:
            root_uuid = uuid.UUID(str(norm["batch_root_id"]))
            root_ev = db.execute(select(SecurityEvent).where(SecurityEvent.id == root_uuid)).scalar_one_or_none()
            if root_ev and root_ev.normalized_payload:
                file_b64 = root_ev.normalized_payload.get("uploaded_file_b64")
                filename = filename or root_ev.normalized_payload.get("uploaded_filename") or ""
        except Exception:
            pass

    if file_b64:
        file_bytes = base64.b64decode(file_b64)
        out_name = filename or f"log_{str(ev.id).split('-')[0]}.log"
    else:
        payload_export = {
            "event_id": str(ev.id),
            "event_time": ev.event_time.isoformat(),
            "severity": ev.severity.value if hasattr(ev.severity, "value") else str(ev.severity),
            "event_type": ev.event_type,
            "hostname": ev.hostname,
            "username": ev.username,
            "source_ip": ev.source_ip,
            "process_name": ev.process_name,
            "raw_payload": ev.raw_payload,
        }
        file_bytes = json.dumps(payload_export, indent=2, default=str).encode("utf-8")
        out_name = f"log_{str(ev.id).split('-')[0]}.json"

    lower = out_name.lower()
    media_type = (
        "text/csv" if lower.endswith(".csv") else
        "application/json" if lower.endswith(".json") else
        "application/zip" if lower.endswith(".zip") else
        "application/octet-stream" if lower.endswith(".evtx") else
        "text/plain"
    )
    return ev, file_bytes, out_name, media_type


@router.post("/events/{event_id}/redetect", summary="Re-run log threat detection on a stored log event")
def redetect_log_event(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    workspace = _get_user_workspace(db, current_user)
    ev = db.execute(
        select(SecurityEvent).where(
            SecurityEvent.id == event_id,
            SecurityEvent.workspace_id == workspace.id,
        )
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Log event not found.")

    raw = ev.raw_payload if isinstance(ev.raw_payload, dict) else {}
    msg_lower = (
        str(raw.get("message") or raw.get("raw") or "")
        + " "
        + str(ev.process_name or "")
        + " "
        + str(ev.event_type or "")
        + " "
        + json.dumps(raw, default=str)
    ).lower()

    sev_rank = {
        EventSeverity.INFO: 0,
        EventSeverity.LOW: 1,
        EventSeverity.MEDIUM: 2,
        EventSeverity.HIGH: 3,
        EventSeverity.CRITICAL: 4,
    }
    if any(k in msg_lower for k in ["critical", "mimikatz", "sekurlsa", "lsass", "procdump", "vssadmin delete", "wevtutil cl", "clear-eventlog", "ransom", "reverse shell", "meterpreter", "1102"]):
        if sev_rank[EventSeverity.CRITICAL] > sev_rank.get(ev.severity, 0):
            ev.severity = EventSeverity.CRITICAL
    elif any(k in msg_lower for k in ["sudo", "powershell", "-enc", "4625", "4672", "4697", "4698", "4720", "4732", "7045", "failed password", "invalid user", "authentication failure", "certutil", "mshta", "rundll32", "regsvr32", "bitsadmin", "privilege", "brute force", "bruteforce", "sql injection", "sqli", "xss", "cobalt", "beacon", "exfiltration", "port scan", "nmap", "sqlmap", "hydra", "exploit", "malware", "trojan", "backdoor", "rootkit", "keylogger", "unauthorized", "schtasks", "sc create", "net localgroup", "net user", "whoami"]):
        if sev_rank[EventSeverity.HIGH] > sev_rank.get(ev.severity, 0):
            ev.severity = EventSeverity.HIGH
    elif any(k in msg_lower for k in ["fail", "error", "denied", "warning", "suspicious", "4688", "4104", "4768", "4769", "4776", "5140", "5145"]):
        if sev_rank[EventSeverity.MEDIUM] > sev_rank.get(ev.severity, 0):
            ev.severity = EventSeverity.MEDIUM

    from app.agents.base import AgentContext
    from app.agents.log_analysis import LogAnalysisAgent

    agent = LogAnalysisAgent(config={})
    res = agent.process(AgentContext(db=db, event=ev, source=None, workspace_id=workspace.id))
    for f in res.findings:
        f.workspace_id = workspace.id
        db.add(f)
        if sev_rank.get(f.severity, 0) > sev_rank.get(ev.severity, 0):
            ev.severity = f.severity

    db.commit()
    return {
        "event_id": str(ev.id),
        "severity": ev.severity.value if hasattr(ev.severity, "value") else str(ev.severity),
        "findings_count": len(res.findings),
    }


@router.get("/events/{event_id}/download", summary="Download an analyzed log file (.evtx, .csv, .json, .log)")
def download_log_file(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
):
    from fastapi import Response
    _, file_bytes, filename, media_type = _authorize_and_build_log_file(event_id, db, current_user)
    return Response(
        content=file_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/events/{event_id}/save-to-case", status_code=status.HTTP_201_CREATED, summary="Save shared log file to Analyst My Cases")
def save_log_to_case(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    from app.models.analyst import AnalystProfile
    from app.models.enums import CasePriority, EvidenceType, FindingCategory
    from app.models.evidence import SecurityEvidence
    from app.schemas.case import CaseCreate
    from app.services import case_service

    ev, file_bytes, filename, media_type = _authorize_and_build_log_file(event_id, db, current_user)
    analyst_ws = _get_user_workspace(db, current_user)
    sha256_hex = hashlib.sha256(file_bytes).hexdigest()

    analyst_profile = db.execute(
        select(AnalystProfile).where(AnalystProfile.user_id == current_user.id)
    ).scalar_one_or_none()

    sev = ev.severity if ev.severity != EventSeverity.INFO else EventSeverity.MEDIUM
    case_priority = CasePriority.HIGH if ev.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL) else CasePriority.MEDIUM
    case_dto = CaseCreate(
        title=f"Log Investigation: {filename[:50]} ({ev.hostname or 'host'})",
        description=(
            f"Log File: {filename}\n"
            f"Host: {ev.hostname or 'unknown'}\n"
            f"Event Type: {ev.event_type}\n"
            f"Severity: {ev.severity.value if hasattr(ev.severity, 'value') else str(ev.severity)}\n"
            f"SHA-256: {sha256_hex}"
        ),
        priority=case_priority,
        severity=sev,
        category=FindingCategory.PRIVILEGE_ESCALATION if "privilege" in ev.event_type else FindingCategory.OTHER,
        assigned_to_id=current_user.id if analyst_profile is not None else None,
        tags=["log-evidence", filename.split(".")[-1].lower() if "." in filename else "log"],
        context={
            "log_event_id": str(ev.id),
            "log_filename": filename,
            "hostname": ev.hostname,
            "sha256": sha256_hex,
        },
    )

    sec_case = case_service.create_case(
        db,
        dto=case_dto,
        actor=current_user,
        workspace_id=analyst_ws.id,
    )

    evidence = SecurityEvidence.build(
        workspace_id=sec_case.workspace_id,
        case_id=sec_case.id,
        original_filename=filename,
        stored_filename=filename,
        content_hash=sha256_hex,
        file_size_bytes=len(file_bytes),
        evidence_type=EvidenceType.FILE,
        uploaded_by_id=current_user.id,
        description=f"Shared log evidence {filename} from host {ev.hostname or 'unknown'}",
        mime_type=media_type,
        event_ids=[str(ev.id)],
        tags=["log-evidence"],
        metadata={"hostname": ev.hostname, "event_type": ev.event_type, "filename": filename},
    )
    try:
        storage_path = evidence.get_storage_path()
        storage_path.parent.mkdir(parents=True, exist_ok=True)
        storage_path.write_bytes(file_bytes)
    except OSError as disk_err:
        logger.warning("Could not write log file to disk (%s); persisting DB record only.", disk_err)

    db.add(evidence)
    db.commit()

    return {
        "case_id": str(sec_case.id),
        "case_number": sec_case.case_number,
        "evidence_id": str(evidence.id),
        "filename": filename,
        "hostname": ev.hostname or "unknown",
    }
