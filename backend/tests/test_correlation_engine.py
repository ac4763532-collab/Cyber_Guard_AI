from datetime import datetime, timezone

from app.agents.ioc_correlation.agent import run_correlation_for_event
from app.core.security import create_access_token
from app.models.enums import EventCategory, EventSeverity, FindingCategory, UserStatus
from app.models.event import SecurityEvent
from app.models.finding import AgentFinding
from app.services import user_service, workspace_service


def test_cross_channel_kill_chain_and_api(client, db_session):
    owner = user_service.create_user(
        db_session,
        email="corr_owner@corp.com",
        password="ValidPassword123!",
        full_name="Correlation Owner",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()
    ws = workspace_service.create_personal_workspace(db_session, owner)
    db_session.commit()

    now = datetime.now(timezone.utc)

    # 1) Email event + finding
    email_ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.EMAIL,
        event_type="email_analyzed",
        event_time=now,
        fingerprint="e" * 64,
        severity=EventSeverity.HIGH,
        domain="evil-c2.example",
        email_address="attacker@evil-c2.example",
        raw_payload={},
        normalized_payload={},
    )
    db_session.add(email_ev)
    db_session.flush()

    email_finding = AgentFinding.build(
        workspace_id=ws.id,
        source_id=None,
        agent_name="email_analysis",
        rule_id="email.suspicious_url",
        severity=EventSeverity.HIGH,
        category=FindingCategory.PHISHING,
        title="Phishing link to evil-c2.example",
        description="Phishing email detected",
        confidence=0.9,
        primary_event_id=email_ev.id,
        event_ids=[str(email_ev.id)],
        evidence={"domain": "evil-c2.example"},
        mitre_techniques=["T1566.002"],
        fingerprint="ef" * 32,
    )
    db_session.add(email_finding)

    # 2) Log event + finding sharing hostname/username + domain
    log_ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.AUTHENTICATION,
        event_type="failed_login",
        event_time=now,
        fingerprint="b" * 64,
        severity=EventSeverity.HIGH,
        username="alice",
        hostname="win-pc-01",
        domain="evil-c2.example",
        raw_payload={},
        normalized_payload={},
    )
    db_session.add(log_ev)
    db_session.flush()

    log_finding = AgentFinding.build(
        workspace_id=ws.id,
        source_id=None,
        agent_name="log_analysis",
        rule_id="log.suspicious_process",
        severity=EventSeverity.HIGH,
        category=FindingCategory.SUSPICIOUS_LOGIN,
        title="PowerShell contacted evil-c2.example",
        description="Encoded PowerShell execution",
        confidence=0.88,
        primary_event_id=log_ev.id,
        event_ids=[str(log_ev.id)],
        evidence={"username": "alice", "domain": "evil-c2.example"},
        mitre_techniques=["T1059.001"],
        fingerprint="ab" * 32,
    )
    db_session.add(log_finding)

    # 3) Network event sharing domain + username
    net_ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.NETWORK,
        event_type="network_flow",
        event_time=now,
        fingerprint="c" * 64,
        severity=EventSeverity.HIGH,
        source_ip="10.0.0.50",
        destination_ip="198.51.100.77",
        domain="evil-c2.example",
        username="alice",
        raw_payload={},
        normalized_payload={},
    )
    db_session.add(net_ev)
    db_session.commit()

    corr_res = run_correlation_for_event(db_session, net_ev)
    assert corr_res is not None
    assert len(corr_res.findings) >= 1
    db_session.commit()

    token = create_access_token(
        subject=str(owner.id),
        extra_claims={"role": str(owner.role), "email": owner.email},
    )
    resp = client.get(
        "/api/v1/correlation/chains",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] >= 1
    chain = next((c for c in body["chains"] if c["rule_id"] == "ioc_correlation.kill_chain"), body["chains"][0])
    assert "evil-c2.example" in chain["shared_indicators"]
    assert chain["risk_score"] >= 80
    assert len(chain["timeline"]) >= 2


def test_private_only_iocs_do_not_false_correlate(db_session):
    owner = user_service.create_user(
        db_session,
        email="noise_owner@corp.com",
        password="ValidPassword123!",
        full_name="Noise Owner",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()
    ws = workspace_service.create_personal_workspace(db_session, owner)
    db_session.commit()

    now = datetime.now(timezone.utc)
    ev1 = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.NETWORK,
        event_type="network_flow",
        event_time=now,
        fingerprint="1" * 64,
        severity=EventSeverity.MEDIUM,
        source_ip="192.168.1.10",
        destination_ip="192.168.1.1",
        raw_payload={},
        normalized_payload={},
    )
    db_session.add(ev1)
    db_session.flush()
    db_session.add(
        AgentFinding.build(
            workspace_id=ws.id,
            source_id=None,
            agent_name="network_analysis",
            rule_id="network.test",
            severity=EventSeverity.MEDIUM,
            category=FindingCategory.PORT_SCAN,
            title="Local traffic",
            description="Local",
            confidence=0.6,
            primary_event_id=ev1.id,
            event_ids=[str(ev1.id)],
            evidence={"source_ip": "192.168.1.10", "ips": ["192.168.1.1"]},
            fingerprint="1f" * 32,
        )
    )
    ev2 = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.NETWORK,
        event_type="network_flow",
        event_time=now,
        fingerprint="2" * 64,
        severity=EventSeverity.MEDIUM,
        source_ip="192.168.1.10",
        destination_ip="192.168.1.1",
        raw_payload={},
        normalized_payload={},
    )
    db_session.add(ev2)
    db_session.commit()

    corr_res = run_correlation_for_event(db_session, ev2)
    assert corr_res is not None
    assert len(corr_res.findings) == 0
