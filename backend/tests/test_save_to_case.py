from datetime import datetime, timezone

from app.core.security import create_access_token
from app.models.direct_message import DirectMessage
from app.models.enums import EventCategory, EventSeverity, UserStatus
from app.models.event import SecurityEvent
from app.services import user_service, workspace_service


def test_save_eml_to_case_as_analyst(client, db_session):
    owner = user_service.create_user(
        db_session,
        email="owner_eml@corp.com",
        password="ValidPassword123!",
        full_name="Owner User",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    analyst = user_service.create_user(
        db_session,
        email="analyst_eml@corp.com",
        password="ValidPassword123!",
        full_name="Analyst User",
        role="analyst",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()

    ws = workspace_service.create_personal_workspace(db_session, owner)
    db_session.commit()

    ev = SecurityEvent(
        workspace_id=ws.id,
        category=EventCategory.EMAIL,
        event_type="email_analyzed",
        event_time=datetime.now(timezone.utc),
        fingerprint="a" * 64,
        severity=EventSeverity.HIGH,
        email_address="phish@evil.com",
        raw_payload={"headers": {"From": "phish@evil.com", "Subject": "Urgent"}, "body_text": "hello"},
        normalized_payload={"subject": "Urgent", "ml_evaluation": {"risk_score": 85.0}},
    )
    db_session.add(ev)
    db_session.commit()

    dm = DirectMessage(
        sender_id=owner.id,
        recipient_id=analyst.id,
        body=f"Please check [EML_FILE:{ev.id}|Urgent]",
    )
    db_session.add(dm)
    db_session.commit()

    token = create_access_token(
        subject=str(analyst.id),
        extra_claims={"role": "analyst", "public_user_id": analyst.public_user_id},
    )
    resp = client.post(
        f"/api/v1/email/messages/{ev.id}/save-to-case",
        headers={"Authorization": f"Bearer {token}", "Origin": "https://cyberguard-nz79.onrender.com"},
    )
    assert resp.status_code == 201, f"Unexpected {resp.status_code}: {resp.text}"
    data = resp.json()
    assert data["sender"] == "phish@evil.com"
    assert data["case_number"].startswith("CG-")
