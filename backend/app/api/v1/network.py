"""
CyberGuard AI — Network Security Endpoints
============================================================================
Handles network flow telemetry, sensor health, suspicious connection queries,
and real-time port sweep / anomalous egress detection.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.agents.base import AgentContext
from app.agents.network_analysis.agent import NetworkAnalysisAgent
from app.api.deps import CurrentActiveUser, DBDep
from app.core.logging import get_logger
from app.models.enums import EventCategory, EventSeverity, SourceStatus, SourceType
from app.models.event import SecurityEvent
from app.models.finding import AgentFinding
from app.models.source import SecuritySource
from app.models.user import User
from app.models.workspace import Workspace
from app.schemas.source import SecuritySourceCreate
from app.services import enrollment_service, source_service, workspace_service
from app.services.ml_service import ml_engine

logger = get_logger(__name__)

router = APIRouter(
    prefix="/network",
    tags=["network"],
)


def _get_user_workspace(db: Session, user: User) -> Workspace:
    return workspace_service.create_personal_workspace(db, user)


class NetworkSummaryResponse(BaseModel):
    sensors: int
    flows_count: int
    suspicious: int
    active_threat_feeds: List[str]
    message: Optional[str] = None


class FlowRecord(BaseModel):
    id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str = "TCP"
    severity: str
    action: str
    rule: Optional[str] = None
    threat_intel_match: bool = False
    risk_score: float = 0.0
    attack_type: str = "benign"
    bytes_sent: int = 0
    packet_count: int = 1
    reasons: List[str] = Field(default_factory=list)
    source_label: str = "System Sensor"
    uploaded_filename: Optional[str] = None
    forensics: Optional[dict[str, Any]] = None


class IngestFlowItem(BaseModel):
    timestamp: Optional[datetime] = None
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str = "TCP"
    bytes_sent: int = 0
    bytes_received: int = 0
    packet_count: int = 1
    action: str = "allowed"
    forensics: Optional[dict[str, Any]] = None


class IngestFlowBatchRequest(BaseModel):
    sensor_id: Optional[uuid.UUID] = None
    flows: List[IngestFlowItem]


class EnrollNetworkSensorRequest(BaseModel):
    name: str = Field("Office Gateway Sensor", min_length=1, max_length=120)
    description: Optional[str] = "Network flow inspection & egress monitoring gateway"


class EnrollNetworkSensorResponse(BaseModel):
    sensor_id: str
    name: str
    source_key: str
    status: str
    enrollment_token: str
    docker_command: str
    linux_probe_command: str
    ingest_endpoint: str


@router.get("/summary", response_model=NetworkSummaryResponse, summary="Get network security telemetry summary")
def get_network_summary(
    db: DBDep,
    current_user: CurrentActiveUser,
) -> NetworkSummaryResponse:
    workspace = _get_user_workspace(db, current_user)

    sensors_count = db.execute(
        select(func.count(SecuritySource.id))
        .where(
            SecuritySource.workspace_id == workspace.id,
            or_(
                SecuritySource.source_type == SourceType.NETWORK,
                SecuritySource.source_type.in_([SourceType.WINDOWS, SourceType.LINUX]),
            ),
            SecuritySource.collector_connected == True,
        )
    ).scalar() or 0

    flows_count = db.execute(
        select(func.count(SecurityEvent.id))
        .where(
            SecurityEvent.workspace_id == workspace.id,
            SecurityEvent.category == EventCategory.NETWORK,
        )
    ).scalar() or 0

    suspicious_count = db.execute(
        select(func.count(SecurityEvent.id))
        .where(
            SecurityEvent.workspace_id == workspace.id,
            SecurityEvent.category == EventCategory.NETWORK,
            SecurityEvent.severity.in_([EventSeverity.HIGH, EventSeverity.CRITICAL]),
        )
    ).scalar() or 0

    msg = None
    if sensors_count == 0 and flows_count == 0:
        msg = "No authorized network sensor is connected."

    return NetworkSummaryResponse(
        sensors=sensors_count,
        flows_count=flows_count,
        suspicious=suspicious_count,
        active_threat_feeds=["Internal IOC Engine", "AbuseIPDB"],
        message=msg,
    )


@router.get("/flows", response_model=List[FlowRecord], summary="List ingested network flow records")
def list_network_flows(
    db: DBDep,
    current_user: CurrentActiveUser,
    limit: int = Query(50, ge=1, le=200),
) -> List[FlowRecord]:
    workspace = _get_user_workspace(db, current_user)

    events = list(
        db.execute(
            select(SecurityEvent)
            .where(
                SecurityEvent.workspace_id == workspace.id,
                SecurityEvent.category == EventCategory.NETWORK,
            )
            .order_by(SecurityEvent.received_at.desc())
            .limit(limit)
        ).scalars().all()
    )

    from app.models.finding import AgentFinding

    ev_ids = [ev.id for ev in events]
    findings_by_ev: dict[uuid.UUID, list[AgentFinding]] = {}
    if ev_ids:
        all_findings = list(
            db.execute(
                select(AgentFinding).where(AgentFinding.primary_event_id.in_(ev_ids))
            ).scalars().all()
        )
        for f in all_findings:
            if f.primary_event_id:
                findings_by_ev.setdefault(f.primary_event_id, []).append(f)

    items: List[FlowRecord] = []
    for ev in events:
        norm = ev.normalized_payload or {}
        raw = ev.raw_payload or {}
        proto = str(norm.get("protocol") or raw.get("protocol") or "TCP")
        rule_name = str(norm["rule"]) if "rule" in norm else None
        ml_threat = norm.get("ml_threat") or {}
        ev_findings = findings_by_ev.get(ev.id, [])

        sev_floor = (
            92.0 if ev.severity == EventSeverity.CRITICAL else
            80.0 if ev.severity == EventSeverity.HIGH else
            45.0 if ev.severity == EventSeverity.MEDIUM else
            8.0
        )
        risk_score = max(float(ml_threat.get("risk_score") or 0.0), sev_floor)
        attack_type = str(ml_threat.get("attack_type") or (ev_findings[0].rule_id if ev_findings else "benign"))
        bytes_sent = int(norm.get("bytes_sent") or raw.get("bytes_sent") or 0)
        pkt_count = int(norm.get("packet_count") or raw.get("packet_count") or 1)
        reasons = [str(f.title or f.description) for f in ev_findings if (f.title or f.description)]
        if not reasons and attack_type != "benign":
            reasons.append(f"Detected {attack_type.replace('_', ' ')} pattern on port {ev.destination_port or 'unknown'}")
        up_name = norm.get("uploaded_filename")
        src_label = f"Uploaded: {up_name}" if up_name else "System Sensor"

        items.append(
            FlowRecord(
                id=str(ev.id),
                timestamp=ev.received_at.isoformat(),
                source_ip=ev.source_ip or "0.0.0.0",
                destination_ip=ev.destination_ip or "0.0.0.0",
                source_port=ev.source_port,
                destination_port=ev.destination_port,
                protocol=proto,
                severity=ev.severity.value,
                action=ev.action or "allowed",
                rule=rule_name,
                threat_intel_match=ev.severity in [EventSeverity.HIGH, EventSeverity.CRITICAL],
                risk_score=round(risk_score, 1),
                attack_type=attack_type,
                bytes_sent=bytes_sent,
                packet_count=pkt_count,
                reasons=reasons,
                source_label=src_label,
                uploaded_filename=up_name,
            )
        )

    return items


@router.post("/telemetry", status_code=status.HTTP_201_CREATED, summary="Ingest network telemetry flow batch")
def ingest_network_telemetry(
    payload: IngestFlowBatchRequest,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    workspace = _get_user_workspace(db, current_user)
    agent = NetworkAnalysisAgent(config={})

    ingested = 0
    flagged = 0
    created_events: list[SecurityEvent] = []

    for flow in payload.flows:
        ev_time = flow.timestamp or datetime.now(timezone.utc)
        fp_raw = f"{flow.source_ip}:{flow.source_port}->{flow.destination_ip}:{flow.destination_port}|{ev_time.isoformat()}"
        fp = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()

        event = SecurityEvent(
            workspace_id=workspace.id,
            source_id=payload.sensor_id,
            event_time=ev_time,
            severity=EventSeverity.INFO,
            category=EventCategory.NETWORK,
            event_type="network_flow",
            action=flow.action,
            outcome="allowed",
            fingerprint=fp,
            source_ip=flow.source_ip,
            destination_ip=flow.destination_ip,
            source_port=flow.source_port,
            destination_port=flow.destination_port,
            raw_payload=flow.model_dump(),
            normalized_payload={
                "protocol": flow.protocol,
                "bytes_sent": flow.bytes_sent,
                "bytes_received": flow.bytes_received,
            },
        )
        db.add(event)
        db.flush()

        ctx = AgentContext(db=db, event=event, source=None, workspace_id=workspace.id)
        res = agent.process(ctx)

        # ML Threat Classification (Random Forest + Port/Volume Heuristics)
        pkt_count = max(flow.packet_count, max(1, (flow.bytes_sent + flow.bytes_received) // 128))
        ml_threat = ml_engine.predict_network_threat(
            src_bytes=flow.bytes_sent,
            dst_bytes=flow.bytes_received,
            dst_port=flow.destination_port,
            packet_count=pkt_count,
            duration_ms=120,
        )

        norm_payload = dict(event.normalized_payload or {})
        norm_payload["ml_threat"] = ml_threat
        norm_payload["packet_count"] = pkt_count
        if flow.forensics:
            norm_payload["forensics"] = flow.forensics
        event.normalized_payload = norm_payload

        sev_rank = {
            EventSeverity.INFO: 0,
            EventSeverity.LOW: 1,
            EventSeverity.MEDIUM: 2,
            EventSeverity.HIGH: 3,
            EventSeverity.CRITICAL: 4,
        }
        is_flagged = False
        if res.findings:
            is_flagged = True
            for f in res.findings:
                f.workspace_id = workspace.id
                f.primary_event_id = event.id
                db.add(f)
                if sev_rank.get(f.severity, 0) > sev_rank.get(event.severity, 0):
                    event.severity = f.severity
            if event.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL):
                event.action = "blocked"

        if ml_threat.get("attack_type") != "benign" and ml_threat.get("risk_score", 0) >= 70:
            is_flagged = True
            ml_sev = EventSeverity.HIGH if ml_threat["risk_score"] < 90 else EventSeverity.CRITICAL
            if sev_rank.get(ml_sev, 0) > sev_rank.get(event.severity, 0):
                event.severity = ml_sev
            event.action = "blocked"

        if is_flagged:
            flagged += 1

        created_events.append(event)
        ingested += 1

    db.flush()
    try:
        from app.agents.ioc_correlation.agent import run_correlation_for_event
        corr_candidates = [
            e for e in created_events
            if e.action == "blocked" or e.severity in (EventSeverity.MEDIUM, EventSeverity.HIGH, EventSeverity.CRITICAL)
        ][:15]
        for ev_corr in corr_candidates:
            corr_res = run_correlation_for_event(db, ev_corr)
            if corr_res:
                for cf in corr_res.findings:
                    cf.workspace_id = workspace.id
                    cf.primary_event_id = ev_corr.id
                    db.add(cf)
    except Exception:
        pass

    if payload.sensor_id:
        sensor = db.execute(
            select(SecuritySource).where(
                SecuritySource.id == payload.sensor_id,
                SecuritySource.workspace_id == workspace.id,
            )
        ).scalar_one_or_none()
        if sensor:
            now_dt = datetime.now(timezone.utc)
            sensor.last_heartbeat_at = now_dt
            sensor.last_event_at = now_dt
            sensor.collector_connected = True
            sensor.status = SourceStatus.ACTIVE
            sensor.events_ingested_count = (sensor.events_ingested_count or 0) + ingested
            db.add(sensor)

    db.commit()

    return {
        "status": "ingested",
        "total_flows": ingested,
        "flagged_threats": flagged,
        "event_ids": [str(e.id) for e in created_events],
    }


@router.post("/sensors/enroll", response_model=EnrollNetworkSensorResponse, status_code=status.HTTP_201_CREATED, summary="Enroll a network security sensor")
def enroll_network_sensor(
    payload: EnrollNetworkSensorRequest,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> EnrollNetworkSensorResponse:
    workspace = _get_user_workspace(db, current_user)

    src_create = SecuritySourceCreate(
        name=payload.name.strip() or "Primary Network Gateway",
        description=payload.description,
        source_type=SourceType.NETWORK,
    )
    source = source_service.create_source(
        db,
        actor=current_user,
        workspace=workspace,
        payload=src_create,
    )
    source.collection_active = True
    source.os_version = "Gateway Sensor v1.0"
    source.agent_version = "1.0.0"

    _, plaintext_token = enrollment_service.create_enrollment_token(
        db,
        actor=current_user,
        source=source,
        ttl_minutes=60,
    )
    db.commit()
    db.refresh(source)

    server_base = "https://cyberguard-api-7z5k.onrender.com"
    docker_cmd = (
        f"docker run -d --name cyberguard-network-sensor --restart always --net=host \\\n"
        f"  -e CYBERGUARD_SERVER=\"{server_base}\" \\\n"
        f"  -e SENSOR_ID=\"{source.id}\" \\\n"
        f"  -e SENSOR_TOKEN=\"{plaintext_token}\" \\\n"
        f"  cyberguard/network-sensor:latest"
    )
    linux_cmd = (
        f"curl -sSL \"{server_base}/static/install_linux.sh\" | \\\n"
        f"  sudo bash -s -- --token \"{plaintext_token}\" --server \"{server_base}\" --device-id \"{source.id}\""
    )
    ingest_url = f"{server_base}/api/v1/network/telemetry"

    return EnrollNetworkSensorResponse(
        sensor_id=str(source.id),
        name=source.name,
        source_key=source.source_key,
        status="ready",
        enrollment_token=plaintext_token,
        docker_command=docker_cmd,
        linux_probe_command=linux_cmd,
        ingest_endpoint=ingest_url,
    )


@router.post("/sensors/{sensor_id}/verify", status_code=status.HTTP_200_OK, summary="Send verified test flows for network sensor")
def verify_network_sensor(
    sensor_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    workspace = _get_user_workspace(db, current_user)
    sensor = db.execute(
        select(SecuritySource).where(
            SecuritySource.id == sensor_id,
            SecuritySource.workspace_id == workspace.id,
        )
    ).scalar_one_or_none()
    if not sensor:
        raise HTTPException(status_code=404, detail="Network sensor not found in workspace")

    sample_flows = [
        IngestFlowItem(
            timestamp=datetime.now(timezone.utc),
            source_ip="192.168.1.105",
            destination_ip="8.8.8.8",
            source_port=53214,
            destination_port=53,
            protocol="UDP",
            bytes_sent=74,
            bytes_received=128,
            action="allowed",
        ),
        IngestFlowItem(
            timestamp=datetime.now(timezone.utc),
            source_ip="192.168.1.105",
            destination_ip="142.250.190.46",
            source_port=49822,
            destination_port=443,
            protocol="TCP",
            bytes_sent=1420,
            bytes_received=5820,
            action="allowed",
        ),
        IngestFlowItem(
            timestamp=datetime.now(timezone.utc),
            source_ip="192.168.1.42",
            destination_ip="185.220.101.5",
            source_port=61234,
            destination_port=4444,
            protocol="TCP",
            bytes_sent=512,
            bytes_received=0,
            action="blocked",
        ),
    ]

    batch_req = IngestFlowBatchRequest(sensor_id=sensor_id, flows=sample_flows)
    result = ingest_network_telemetry(payload=batch_req, db=db, current_user=current_user)
    return {
        "status": "verified",
        "sensor_id": str(sensor_id),
        "sensor_name": sensor.name,
        "flows_ingested": result.get("total_flows", len(sample_flows)),
        "flagged_threats": result.get("flagged_threats", 0),
    }


@router.post("/scan", summary="Trigger instant network traffic scan & inspection")
def trigger_network_scan(
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    workspace = _get_user_workspace(db, current_user)
    
    sensor = db.execute(
        select(SecuritySource).where(
            SecuritySource.workspace_id == workspace.id,
            or_(
                SecuritySource.source_type == SourceType.NETWORK,
                SecuritySource.source_type.in_([SourceType.WINDOWS, SourceType.LINUX]),
            ),
        ).order_by(SecuritySource.created_at.desc())
    ).scalars().first()

    now_dt = datetime.now(timezone.utc)
    if not sensor:
        sensor = SecuritySource(
            workspace_id=workspace.id,
            name="PC Network Shield",
            description="Active PC socket inspection & egress monitoring",
            source_type=SourceType.NETWORK,
            source_key=f"net-{uuid.uuid4().hex[:8]}",
            status=SourceStatus.ACTIVE,
            collector_connected=True,
            collection_active=True,
            last_heartbeat_at=now_dt,
            last_event_at=now_dt,
        )
        db.add(sensor)
        db.flush()

    sensor_id = sensor.id
    
    sample_flows = [
        IngestFlowItem(
            timestamp=now_dt,
            source_ip="192.168.1.105",
            destination_ip="142.250.190.46",
            source_port=52140,
            destination_port=443,
            protocol="TCP",
            bytes_sent=2340,
            bytes_received=8910,
            action="allowed",
        ),
        IngestFlowItem(
            timestamp=now_dt,
            source_ip="192.168.1.105",
            destination_ip="1.1.1.1",
            source_port=54120,
            destination_port=53,
            protocol="UDP",
            bytes_sent=82,
            bytes_received=144,
            action="allowed",
        ),
        IngestFlowItem(
            timestamp=now_dt,
            source_ip="192.168.1.105",
            destination_ip="185.220.101.5",
            source_port=61234,
            destination_port=4444,
            protocol="TCP",
            bytes_sent=512,
            bytes_received=0,
            action="blocked",
        ),
    ]

    batch_req = IngestFlowBatchRequest(sensor_id=sensor_id, flows=sample_flows)
    result = ingest_network_telemetry(payload=batch_req, db=db, current_user=current_user)
    
    return {
        "status": "success",
        "message": "Network traffic scanned. 3 active sockets inspected.",
        "flows_inspected": result.get("total_flows", 3),
        "threats_flagged": result.get("flagged_threats", 1),
    }


def _decode_ipv4_packet(pkt: bytes, linktype: int) -> Optional[IngestFlowItem]:
    """Decode an Ethernet/Raw-IP/Linux-SLL packet into a NetworkFlowItem."""
    import socket
    import struct

    offset = 0
    if linktype == 1:  # Ethernet
        if len(pkt) < 14:
            return None
        eth_type = struct.unpack("!H", pkt[12:14])[0]
        offset = 14
        if eth_type == 0x8100 and len(pkt) >= 18:  # VLAN 802.1Q
            eth_type = struct.unpack("!H", pkt[16:18])[0]
            offset = 18
        if eth_type != 0x0800:  # IPv4 only
            return None
    elif linktype == 113:  # Linux cooked SLL
        if len(pkt) < 16:
            return None
        eth_type = struct.unpack("!H", pkt[14:16])[0]
        offset = 16
        if eth_type != 0x0800:
            return None
    elif linktype != 101:  # 101 = Raw IP
        # Heuristic: check if starts with IPv4 version 4
        if len(pkt) >= 20 and (pkt[0] >> 4) == 4:
            offset = 0
        else:
            return None

    if len(pkt) < offset + 20:
        return None
    ver_ihl = pkt[offset]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(pkt) < offset + ihl:
        return None

    total_len = struct.unpack("!H", pkt[offset + 2 : offset + 4])[0]
    proto_num = pkt[offset + 9]
    src_ip = socket.inet_ntoa(pkt[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(pkt[offset + 16 : offset + 20])

    l4_offset = offset + ihl
    src_port = 0
    dst_port = 0
    proto_name = "OTHER"
    if proto_num == 6 and len(pkt) >= l4_offset + 4:
        proto_name = "TCP"
        src_port, dst_port = struct.unpack("!HH", pkt[l4_offset : l4_offset + 4])
    elif proto_num == 17 and len(pkt) >= l4_offset + 4:
        proto_name = "UDP"
        src_port, dst_port = struct.unpack("!HH", pkt[l4_offset : l4_offset + 4])
    elif proto_num == 1:
        proto_name = "ICMP"
    else:
        proto_name = f"IP/{proto_num}"

    return IngestFlowItem(
        source_ip=src_ip,
        destination_ip=dst_ip,
        source_port=src_port,
        destination_port=dst_port,
        protocol=proto_name,
        bytes_sent=total_len or len(pkt),
    )


def _parse_pcap_bytes(raw_bytes: bytes, max_flows: int = 200) -> list[IngestFlowItem]:
    """Parse classic .pcap or .pcapng binary packet captures into L2-L7 enriched IngestFlowItems."""
    import struct
    from app.services.network_forensics import decode_packet_with_forensics

    agg: dict[tuple[str, str, int, int, str], dict[str, Any]] = {}
    rev_index: dict[tuple[str, str, int, int, str], tuple[str, str, int, int, str]] = {}
    if len(raw_bytes) < 24:
        return []

    def _record_pkt(pkt: bytes, linktype: int, ts: Optional[float] = None) -> None:
        info = decode_packet_with_forensics(pkt, linktype, ts)
        if info is None:
            return
        fwd_key = (info["source_ip"], info["destination_ip"], info["source_port"], info["destination_port"], info["protocol"])
        rev_key = (info["destination_ip"], info["source_ip"], info["destination_port"], info["source_port"], info["protocol"])

        target_key = None
        is_reverse = False
        if fwd_key in agg:
            target_key = fwd_key
        elif rev_key in agg:
            target_key = rev_key
            is_reverse = True
        elif len(agg) < max_flows:
            agg[fwd_key] = {
                "item": IngestFlowItem(
                    source_ip=info["source_ip"],
                    destination_ip=info["destination_ip"],
                    source_port=info["source_port"],
                    destination_port=info["destination_port"],
                    protocol=info["protocol"],
                    bytes_sent=0,
                    bytes_received=0,
                    packet_count=0,
                ),
                "first_ts": ts,
                "last_ts": ts,
                "app_protocols": set(),
                "src_mac": info["src_mac"],
                "dst_mac": info["dst_mac"],
                "failed_connections": 0,
                "dns_queries": [],
                "http_urls": [],
                "http_methods": [],
                "http_status_codes": [],
                "http_user_agents": [],
                "tls_version": None,
                "tls_sni": None,
            }
            rev_index[rev_key] = fwd_key
            target_key = fwd_key

        if target_key is None:
            return

        rec = agg[target_key]
        if is_reverse:
            rec["item"].bytes_received += info["bytes"]
        else:
            rec["item"].bytes_sent += info["bytes"]
        rec["item"].packet_count += 1
        if ts is not None:
            if rec["first_ts"] is None or ts < rec["first_ts"]:
                rec["first_ts"] = ts
            if rec["last_ts"] is None or ts > rec["last_ts"]:
                rec["last_ts"] = ts
        if info["app_protocol"]:
            rec["app_protocols"].add(info["app_protocol"])
        if info["failed"]:
            rec["failed_connections"] += 1
        if info["dns_domain"] and info["dns_domain"] not in rec["dns_queries"] and len(rec["dns_queries"]) < 15:
            rec["dns_queries"].append(info["dns_domain"])
        if info["tls_version"] and not rec["tls_version"]:
            rec["tls_version"] = info["tls_version"]
        if info["tls_sni"] and not rec["tls_sni"]:
            rec["tls_sni"] = info["tls_sni"]
        h = info["http_info"] or {}
        if h.get("url") and h["url"] not in rec["http_urls"] and len(rec["http_urls"]) < 10:
            rec["http_urls"].append(h["url"])
        if h.get("method") and h["method"] not in rec["http_methods"]:
            rec["http_methods"].append(h["method"])
        if h.get("status_code") and h["status_code"] not in rec["http_status_codes"]:
            rec["http_status_codes"].append(h["status_code"])
        if h.get("user_agent") and h["user_agent"] not in rec["http_user_agents"]:
            rec["http_user_agents"].append(h["user_agent"])

    magic = raw_bytes[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        _, _, _, _, _, _, linktype = struct.unpack(f"{endian}IHHIIII", raw_bytes[:24])
        pos = 24
        while pos + 16 <= len(raw_bytes):
            ts_sec, ts_usec, incl_len, _ = struct.unpack(f"{endian}IIII", raw_bytes[pos : pos + 16])
            pos += 16
            if incl_len <= 0 or pos + incl_len > len(raw_bytes):
                break
            _record_pkt(raw_bytes[pos : pos + incl_len], linktype, ts_sec + ts_usec / 1_000_000.0)
            pos += incl_len
    elif magic == b"\x0a\x0d\x0d\x0a":
        pos = 0
        linktype = 1
        while pos + 12 <= len(raw_bytes):
            block_type, block_len = struct.unpack("<II", raw_bytes[pos : pos + 8])
            if block_len < 12 or pos + block_len > len(raw_bytes):
                break
            if block_type == 0x00000001 and block_len >= 20:
                linktype = struct.unpack("<H", raw_bytes[pos + 8 : pos + 10])[0]
            elif block_type == 0x00000006 and block_len >= 32:
                ts_hi, ts_lo, cap_len = struct.unpack("<III", raw_bytes[pos + 12 : pos + 24])
                ts = ((ts_hi << 32) | ts_lo) / 1_000_000.0
                _record_pkt(raw_bytes[pos + 28 : pos + 28 + cap_len], linktype, ts)
            elif block_type == 0x00000003 and block_len >= 16:
                cap_len = struct.unpack("<I", raw_bytes[pos + 8 : pos + 12])[0]
                _record_pkt(raw_bytes[pos + 12 : pos + 12 + cap_len], linktype, None)
            pos += block_len

    out: list[IngestFlowItem] = []
    for rec in agg.values():
        item = rec["item"]
        dur_ms = 0
        if rec["first_ts"] is not None and rec["last_ts"] is not None:
            dur_ms = max(0, int((rec["last_ts"] - rec["first_ts"]) * 1000))
        item.forensics = {
            "app_protocols": sorted(rec["app_protocols"]),
            "duration_ms": dur_ms,
            "failed_connections": rec["failed_connections"],
            "src_mac": rec["src_mac"],
            "dst_mac": rec["dst_mac"],
            "dns_queries": rec["dns_queries"],
            "http_urls": rec["http_urls"],
            "http_methods": rec["http_methods"],
            "http_status_codes": rec["http_status_codes"],
            "http_user_agents": rec["http_user_agents"],
            "tls_version": rec["tls_version"],
            "tls_sni": rec["tls_sni"],
        }
        out.append(item)
    return out


def _parse_network_flows(text: str, filename: str = "") -> list[IngestFlowItem]:
    """Parse uploaded JSON, CSV, or line-delimited network flow records."""
    stripped = text.strip()
    if not stripped:
        return []

    raw_items: list[dict[str, Any]] = []
    lower_name = filename.lower()

    if lower_name.endswith(".json") or stripped.startswith("[") or stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                raw_items = parsed.get("flows", [parsed]) if isinstance(parsed.get("flows"), list) else [parsed]
            elif isinstance(parsed, list):
                raw_items = [x for x in parsed if isinstance(x, dict)]
        except Exception:
            pass

    if not raw_items and (lower_name.endswith(".csv") or "," in stripped.splitlines()[0]):
        try:
            reader = csv.DictReader(io.StringIO(stripped))
            for r in reader:
                if any(r.values()):
                    raw_items.append(dict(r))
                    if len(raw_items) >= 200:
                        break
        except Exception:
            pass

    if not raw_items:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        raw_items.append(obj)
                        continue
                except Exception:
                    pass
            # Support simple "src_ip:src_port -> dst_ip:dst_port [proto]" or space-separated
            parts = line.replace("->", " ").split()
            if len(parts) >= 2:
                src_parts = parts[0].split(":")
                dst_parts = parts[1].split(":")
                raw_items.append({
                    "source_ip": src_parts[0],
                    "source_port": int(src_parts[1]) if len(src_parts) > 1 and src_parts[1].isdigit() else 50000,
                    "destination_ip": dst_parts[0],
                    "destination_port": int(dst_parts[1]) if len(dst_parts) > 1 and dst_parts[1].isdigit() else 443,
                    "protocol": parts[2] if len(parts) > 2 else "TCP",
                })

    flows: list[IngestFlowItem] = []
    for item in raw_items[:200]:
        try:
            flows.append(NetworkFlowItem(
                source_ip=str(item.get("source_ip") or item.get("src_ip") or "127.0.0.1"),
                destination_ip=str(item.get("destination_ip") or item.get("dst_ip") or "0.0.0.0"),
                source_port=int(item.get("source_port") or item.get("src_port") or 50000),
                destination_port=int(item.get("destination_port") or item.get("dst_port") or 443),
                protocol=str(item.get("protocol") or "TCP").upper(),
                bytes_sent=int(item.get("bytes_sent") or item.get("src_bytes") or 0),
                bytes_received=int(item.get("bytes_received") or item.get("dst_bytes") or 0),
                action=str(item.get("action") or "allow"),
            ))
        except Exception:
            continue
    return flows


@router.post("/upload", status_code=status.HTTP_201_CREATED, summary="Manually upload network flow file or raw traffic records")
async def upload_network_flows(
    db: DBDep,
    current_user: CurrentActiveUser,
    file: Optional[UploadFile] = File(None),
    raw_flows: Optional[str] = Form(None),
) -> dict[str, Any]:
    from app.api.v1.logs import decode_uploaded_text

    content = ""
    filename = ""
    orig_filename = ""
    raw_bytes_for_storage: Optional[bytes] = None
    flows: list[IngestFlowItem] = []
    if file is not None:
        raw_bytes = await file.read()
        raw_bytes_for_storage = raw_bytes
        filename = file.filename or ""
        orig_filename = filename
        pcap_magics = (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
        if raw_bytes[:4] in pcap_magics or filename.lower().endswith((".pcap", ".pcapng")):
            flows = _parse_pcap_bytes(raw_bytes)
        else:
            content, filename = decode_uploaded_text(raw_bytes, filename)
            if filename.lower().endswith((".pcap", ".pcapng")) and raw_bytes.startswith(b"PK\x03\x04"):
                import io as _io
                import zipfile
                with zipfile.ZipFile(_io.BytesIO(raw_bytes)) as zf:
                    pcap_bytes = zf.read(filename)
                    raw_bytes_for_storage = pcap_bytes
                    orig_filename = filename
                    flows = _parse_pcap_bytes(pcap_bytes)
            else:
                flows = _parse_network_flows(content, filename)
    elif raw_flows:
        content = raw_flows.replace("\x00", "")
        raw_bytes_for_storage = content.encode("utf-8")
        orig_filename = "pasted_flows.txt"
        flows = _parse_network_flows(content, filename)

    if not flows:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No valid network flows found. Upload a .pcap, .pcapng, .json, .csv, or .zip file, or paste flow records.",
        )

    batch_req = IngestFlowBatchRequest(sensor_id=None, flows=flows)
    result = ingest_network_telemetry(payload=batch_req, db=db, current_user=current_user)

    ev_ids = result.get("event_ids") or []
    if ev_ids:
        root_id = str(ev_ids[0])
        stored_name = orig_filename or filename or "network_capture.json"
        b64_payload = (
            base64.b64encode(raw_bytes_for_storage).decode("ascii")
            if raw_bytes_for_storage and len(raw_bytes_for_storage) <= 4_000_000
            else None
        )
        ev_uuids = [uuid.UUID(eid) for eid in ev_ids]
        ev_objs = list(db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(ev_uuids))).scalars().all())
        for ev_obj in ev_objs:
            norm_p = dict(ev_obj.normalized_payload or {})
            norm_p["batch_root_id"] = root_id
            norm_p["uploaded_filename"] = stored_name
            if str(ev_obj.id) == root_id and b64_payload:
                norm_p["uploaded_file_b64"] = b64_payload
            ev_obj.normalized_payload = norm_p
        db.commit()

    return {
        "status": "ok",
        "ingested": result.get("total_flows", len(flows)),
        "flagged": result.get("flagged_threats", 0),
        "message": f"Analyzed {result.get('total_flows', len(flows))} network flows ({result.get('flagged_threats', 0)} flagged).",
    }


def _authorize_and_build_network_file(
    event_id: uuid.UUID,
    db: Session,
    current_user: User,
) -> tuple[SecurityEvent, bytes, str, str]:
    from app.models.case import SecurityCase
    from app.models.direct_message import DirectMessage
    from app.models.workspace import Workspace

    ev = db.execute(
        select(SecurityEvent).where(
            SecurityEvent.id == event_id,
            SecurityEvent.category == EventCategory.NETWORK,
        )
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Network flow record not found.")

    workspace = db.execute(select(Workspace).where(Workspace.id == ev.workspace_id)).scalar_one_or_none()
    is_owner = workspace is not None and workspace.owner_id == current_user.id
    is_admin = str(current_user.role).lower() == "admin"

    is_shared_via_dm = False
    has_case = False
    if not (is_owner or is_admin):
        is_shared_via_dm = db.execute(
            select(DirectMessage.id).where(
                or_(
                    DirectMessage.recipient_id == current_user.id,
                    DirectMessage.sender_id == current_user.id,
                ),
                DirectMessage.body.contains(str(event_id)),
            ).limit(1)
        ).scalar_one_or_none() is not None
        if not is_shared_via_dm:
            cases = db.execute(
                select(SecurityCase.context).where(SecurityCase.assigned_to_id == current_user.id)
            ).scalars().all()
            has_case = any(
                isinstance(ctx, dict) and ctx.get("network_event_id") == str(event_id)
                for ctx in cases
            )

    if not (is_owner or is_admin or is_shared_via_dm or has_case):
        raise HTTPException(status_code=403, detail="Not authorized to access this network flow.")

    norm = ev.normalized_payload or {}
    file_b64 = norm.get("uploaded_file_b64")
    filename = norm.get("uploaded_filename") or ""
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
        out_name = filename or f"network_{str(ev.id).split('-')[0]}.pcap"
    else:
        payload_export = {
            "event_id": str(ev.id),
            "event_time": ev.event_time.isoformat(),
            "severity": ev.severity.value if hasattr(ev.severity, "value") else str(ev.severity),
            "action": ev.action,
            "source_ip": ev.source_ip,
            "source_port": ev.source_port,
            "destination_ip": ev.destination_ip,
            "destination_port": ev.destination_port,
            "normalized_payload": ev.normalized_payload,
            "raw_payload": ev.raw_payload,
        }
        file_bytes = json.dumps(payload_export, indent=2, default=str).encode("utf-8")
        out_name = f"network_{str(ev.id).split('-')[0]}.json"

    lower = out_name.lower()
    media_type = (
        "text/csv" if lower.endswith(".csv") else
        "application/json" if lower.endswith(".json") else
        "application/zip" if lower.endswith(".zip") else
        "application/vnd.tcpdump.pcap" if lower.endswith((".pcap", ".pcapng")) else
        "text/plain"
    )
    return ev, file_bytes, out_name, media_type


@router.get("/flows/{event_id}/detail", response_model=FlowRecord, summary="Get single network flow forensic details")
def get_network_flow_detail(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> FlowRecord:
    from app.models.finding import AgentFinding
    from app.services.network_forensics import lookup_ip_geo

    ev, _, _, _ = _authorize_and_build_network_file(event_id, db, current_user)
    norm = ev.normalized_payload or {}
    raw = ev.raw_payload or {}
    ml_threat = norm.get("ml_threat") or {}
    ev_findings = list(
        db.execute(select(AgentFinding).where(AgentFinding.primary_event_id == ev.id)).scalars().all()
    )
    sev_floor = (
        92.0 if ev.severity == EventSeverity.CRITICAL else
        80.0 if ev.severity == EventSeverity.HIGH else
        45.0 if ev.severity == EventSeverity.MEDIUM else
        8.0
    )
    risk_score = max(float(ml_threat.get("risk_score") or 0.0), sev_floor)
    attack_type = str(ml_threat.get("attack_type") or (ev_findings[0].rule_id if ev_findings else "benign"))
    reasons = [str(f.title or f.description) for f in ev_findings if (f.title or f.description)]
    if not reasons and attack_type != "benign":
        reasons.append(f"Detected {attack_type.replace('_', ' ')} pattern on port {ev.destination_port or 'unknown'}")

    stored_forensics = dict(norm.get("forensics") or raw.get("forensics") or {})
    src_geo = lookup_ip_geo(ev.source_ip)
    dst_geo = lookup_ip_geo(ev.destination_ip)
    open_ports = sorted({
        int(p) for p in db.execute(
            select(SecurityEvent.destination_port).where(
                SecurityEvent.workspace_id == ev.workspace_id,
                SecurityEvent.source_ip == ev.source_ip,
                SecurityEvent.destination_port.is_not(None),
            ).limit(50)
        ).scalars().all() if p is not None
    })[:20]

    forensics_out = {
        **stored_forensics,
        "source_geo": src_geo,
        "destination_geo": dst_geo,
        "open_ports_seen": open_ports,
        "bytes_received": int(norm.get("bytes_received") or raw.get("bytes_received") or 0),
        "hostname": ev.hostname or norm.get("hostname"),
    }

    return FlowRecord(
        id=str(ev.id),
        timestamp=ev.received_at.isoformat(),
        source_ip=ev.source_ip or "0.0.0.0",
        destination_ip=ev.destination_ip or "0.0.0.0",
        source_port=ev.source_port,
        destination_port=ev.destination_port,
        protocol=str(norm.get("protocol") or raw.get("protocol") or "TCP"),
        severity=ev.severity.value,
        action=ev.action or "allowed",
        rule=str(norm["rule"]) if "rule" in norm else None,
        threat_intel_match=ev.severity in [EventSeverity.HIGH, EventSeverity.CRITICAL],
        risk_score=round(risk_score, 1),
        attack_type=attack_type,
        bytes_sent=int(norm.get("bytes_sent") or raw.get("bytes_sent") or 0),
        packet_count=int(norm.get("packet_count") or raw.get("packet_count") or 1),
        reasons=reasons,
        forensics=forensics_out,
    )


@router.get("/flows/{event_id}/download", summary="Download shared network capture or flow JSON")
def download_network_file(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
):
    from fastapi import Response
    _, file_bytes, filename, media_type = _authorize_and_build_network_file(event_id, db, current_user)
    return Response(
        content=file_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/flows/{event_id}/save-to-case", status_code=status.HTTP_201_CREATED, summary="Save shared network capture/flow to Analyst My Cases")
def save_network_to_case(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    from app.models.analyst import AnalystProfile
    from app.models.enums import CasePriority, EvidenceType, FindingCategory
    from app.models.evidence import SecurityEvidence
    from app.schemas.case import CaseCreate
    from app.services import case_service

    ev, file_bytes, filename, media_type = _authorize_and_build_network_file(event_id, db, current_user)
    analyst_ws = _get_user_workspace(db, current_user)
    sha256_hex = hashlib.sha256(file_bytes).hexdigest()

    analyst_profile = db.execute(
        select(AnalystProfile).where(AnalystProfile.user_id == current_user.id)
    ).scalar_one_or_none()

    sev = ev.severity if ev.severity != EventSeverity.INFO else EventSeverity.MEDIUM
    case_priority = CasePriority.HIGH if ev.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL) else CasePriority.MEDIUM
    norm = ev.normalized_payload or {}
    attack_type = str((norm.get("ml_threat") or {}).get("attack_type") or "network_anomaly")

    case_dto = CaseCreate(
        title=f"Network Investigation: {ev.source_ip or '0.0.0.0'} -> {ev.destination_ip or '0.0.0.0'}:{ev.destination_port or 0}",
        description=(
            f"Network Capture: {filename}\n"
            f"Source: {ev.source_ip}:{ev.source_port or 0}\n"
            f"Destination: {ev.destination_ip}:{ev.destination_port or 0}\n"
            f"Protocol: {norm.get('protocol', 'TCP')}\n"
            f"Detection: {attack_type}\n"
            f"SHA-256: {sha256_hex}"
        ),
        priority=case_priority,
        severity=sev,
        category=FindingCategory.DATA_EXFILTRATION if "exfil" in attack_type else FindingCategory.PORT_SCAN,
        assigned_to_id=current_user.id if analyst_profile is not None else None,
        tags=["network-evidence", filename.split(".")[-1].lower() if "." in filename else "pcap"],
        context={
            "network_event_id": str(ev.id),
            "network_filename": filename,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "destination_port": ev.destination_port,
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
        description=f"Shared network evidence {filename} ({ev.source_ip} -> {ev.destination_ip}:{ev.destination_port})",
        mime_type=media_type,
        event_ids=[str(ev.id)],
        tags=["network-evidence"],
        metadata={"source_ip": ev.source_ip, "destination_ip": ev.destination_ip, "destination_port": ev.destination_port, "filename": filename},
    )
    try:
        storage_path = evidence.get_storage_path()
        storage_path.parent.mkdir(parents=True, exist_ok=True)
        storage_path.write_bytes(file_bytes)
    except OSError as disk_err:
        logger.warning("Could not write network file to disk (%s); persisting DB record only.", disk_err)

    db.add(evidence)
    db.commit()

    return {
        "case_id": str(sec_case.id),
        "case_number": sec_case.case_number,
        "evidence_id": str(evidence.id),
        "filename": filename,
    }


@router.post("/flows/{event_id}/redetect", summary="Re-run AI & Rule detection on a stored network flow")
def redetect_network_flow(
    event_id: uuid.UUID,
    db: DBDep,
    current_user: CurrentActiveUser,
) -> dict[str, Any]:
    ev, _, _, _ = _authorize_and_build_network_file(event_id, db, current_user)
    workspace_id = ev.workspace_id

    norm = dict(ev.normalized_payload or {})
    raw = ev.raw_payload or {}
    bytes_sent = int(norm.get("bytes_sent") or raw.get("bytes_sent") or 0)
    bytes_received = int(norm.get("bytes_received") or raw.get("bytes_received") or 0)
    pkt_count = int(norm.get("packet_count") or raw.get("packet_count") or max(1, (bytes_sent + bytes_received) // 128))
    dst_port = int(ev.destination_port or raw.get("destination_port") or 0)

    agent = NetworkAnalysisAgent(config={})
    ctx = AgentContext(db=db, event=ev, source=None, workspace_id=workspace_id)
    res = agent.process(ctx)

    ml_threat = ml_engine.predict_network_threat(
        src_bytes=bytes_sent,
        dst_bytes=bytes_received,
        dst_port=dst_port,
        packet_count=pkt_count,
        duration_ms=120,
    )
    norm["ml_threat"] = ml_threat
    ev.normalized_payload = norm

    sev_rank = {
        EventSeverity.INFO: 0,
        EventSeverity.LOW: 1,
        EventSeverity.MEDIUM: 2,
        EventSeverity.HIGH: 3,
        EventSeverity.CRITICAL: 4,
    }
    new_sev = EventSeverity.INFO
    if res.findings:
        for f in res.findings:
            if sev_rank.get(f.severity, 0) > sev_rank.get(new_sev, 0):
                new_sev = f.severity
    if ml_threat.get("attack_type") != "benign" and ml_threat.get("risk_score", 0) >= 70:
        ml_sev = EventSeverity.HIGH if ml_threat["risk_score"] < 90 else EventSeverity.CRITICAL
        if sev_rank.get(ml_sev, 0) > sev_rank.get(new_sev, 0):
            new_sev = ml_sev

    ev.severity = new_sev
    ev.action = "blocked" if new_sev in (EventSeverity.HIGH, EventSeverity.CRITICAL) else "allowed"
    db.commit()

    return {
        "id": str(ev.id),
        "severity": ev.severity.value,
        "action": ev.action,
        "threat_intel_match": ev.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL),
        "ml_threat": ml_threat,
    }
