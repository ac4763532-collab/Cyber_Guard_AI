import io
import zipfile

from app.api.v1.logs import decode_uploaded_text
from app.core.security import create_access_token
from app.models.enums import UserStatus
from app.services import user_service


def test_decode_uploaded_text_zip_and_nul_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("botsv1.WinEventLog:System.csv", "timestamp,message\n2026-12-25,Failed password\x00 for root\n")

    text, fname = decode_uploaded_text(buf.getvalue(), "botsv1.zip")
    assert fname == "botsv1.WinEventLog:System.csv"
    assert "\x00" not in text
    assert "Failed password for root" in text


def test_upload_zipped_csv_logs_endpoint(client, db_session):
    user = user_service.create_user(
        db_session,
        email="log_uploader@corp.com",
        password="ValidPassword123!",
        full_name="Log Uploader",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()

    token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": "individual", "public_user_id": user.public_user_id},
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("botsv1.WinEventLog:System.csv", "host,message\nwin-pc,Failed password for admin\x00\n")

    resp = client.post(
        "/api/v1/logs/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("botsv1.zip", buf.getvalue(), "application/zip")},
    )
    assert resp.status_code == 201, f"Unexpected {resp.status_code}: {resp.text}"
    assert resp.json()["ingested"] == 1

    # Verify dangerous log entry is persisted with high severity (not downgraded to info)
    summary_resp = client.get(
        "/api/v1/logs/events",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert summary_resp.status_code == 200
    events = summary_resp.json()
    assert len(events) >= 1
    assert events[0]["severity"] in ("high", "critical")

    # Verify log file download and save-to-case work for shared analyst
    ev_id = events[0]["id"]
    dl_resp = client.get(
        f"/api/v1/logs/events/{ev_id}/download",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert dl_resp.status_code == 200
    assert len(dl_resp.content) > 0

    analyst = user_service.create_user(
        db_session,
        email="log_analyst@corp.com",
        password="ValidPassword123!",
        full_name="Log Analyst",
        role="analyst",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()
    from app.models.direct_message import DirectMessage
    db_session.add(DirectMessage(sender_id=user.id, recipient_id=analyst.id, body=f"[LOG_FILE:{ev_id}|botsv1.zip]"))
    db_session.commit()

    analyst_token = create_access_token(
        subject=str(analyst.id),
        extra_claims={"role": "analyst", "public_user_id": analyst.public_user_id},
    )
    case_resp = client.post(
        f"/api/v1/logs/events/{ev_id}/save-to-case",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert case_resp.status_code == 201, f"Unexpected {case_resp.status_code}: {case_resp.text}"
    assert case_resp.json()["case_number"].startswith("CG-")

    # Verify analyst can fetch /events/{ev_id}/explanation for the shared log event
    exp_resp = client.get(
        f"/api/v1/events/{ev_id}/explanation",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert exp_resp.status_code == 200, f"Unexpected {exp_resp.status_code}: {exp_resp.text}"
    assert exp_resp.json()["event_id"] == ev_id
