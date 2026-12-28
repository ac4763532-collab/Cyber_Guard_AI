from datetime import datetime, timezone
from types import SimpleNamespace

from app.agents.base import AgentContext
from app.agents.email_analysis.agent import EmailAnalysisAgent
from app.agents.log_analysis.agent import LogAnalysisAgent
from app.agents.network_analysis.agent import NetworkAnalysisAgent
from app.models.enums import EventCategory, EventSeverity
from app.models.event import SecurityEvent
from app.services import user_service, workspace_service
from app.models.enums import UserStatus


def test_dangerous_email_log_and_network_are_detected(db_session):
    user = user_service.create_user(
        db_session,
        email="danger_test@corp.com",
        password="ValidPassword123!",
        full_name="Danger Test",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()
    ws = workspace_service.create_personal_workspace(db_session, user)
    db_session.commit()
    now = datetime.now(timezone.utc)

    # 1. Dangerous phishing email
    email_ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.EMAIL,
        event_type="email_received",
        event_time=now,
        fingerprint="d1" * 32,
        severity=EventSeverity.INFO,
        raw_payload={
            "headers": {"From": "security@evil-login.top", "Subject": "Urgent: Reset your password"},
            "body_text": "Urgent action required! Your account will be suspended. Click here to verify your account: http://bit.ly/evil",
            "urls": ["http://bit.ly/evil"],
            "attachments": [],
        },
        normalized_payload={},
    )
    db_session.add(email_ev)
    db_session.flush()
    email_res = EmailAnalysisAgent(config={}).process(
        AgentContext(db=db_session, event=email_ev, source=None, workspace_id=ws.id)
    )
    assert len(email_res.findings) >= 1
    assert any(f.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL) for f in email_res.findings)

    # 2. Dangerous log (single mimikatz / powershell -enc event)
    log_ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.PROCESS,
        event_type="manual_log_entry",
        event_time=now,
        fingerprint="d2" * 32,
        severity=EventSeverity.CRITICAL,
        hostname="win-host-01",
        process_name="powershell.exe",
        raw_payload={"message": "powershell.exe -enc SQBFAFgA mimikatz sekurlsa::logonpasswords", "event_id": "4688"},
        normalized_payload={},
    )
    db_session.add(log_ev)
    db_session.flush()
    log_res = LogAnalysisAgent(config={}).process(
        AgentContext(db=db_session, event=log_ev, source=None, workspace_id=ws.id)
    )
    assert len(log_res.findings) >= 1
    assert any(f.severity == EventSeverity.CRITICAL for f in log_res.findings)

    # 3. Dangerous network flow (Metasploit port 4444 even on private IP)
    net_ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.NETWORK,
        event_type="network_flow",
        event_time=now,
        fingerprint="d3" * 32,
        severity=EventSeverity.INFO,
        source_ip="10.0.0.12",
        destination_ip="192.168.1.99",
        source_port=51234,
        destination_port=4444,
        raw_payload={},
        normalized_payload={},
    )
    db_session.add(net_ev)
    db_session.flush()
    net_res = NetworkAnalysisAgent(config={}).process(
        AgentContext(db=db_session, event=net_ev, source=None, workspace_id=ws.id)
    )
    assert len(net_res.findings) >= 1
    assert any(f.severity == EventSeverity.HIGH for f in net_res.findings)
