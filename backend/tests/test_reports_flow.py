from app.core.security import create_access_token
from app.models.enums import UserStatus
from app.services import user_service


def test_request_and_download_pdf_report(client, db_session):
    user = user_service.create_user(
        db_session,
        email="report_user@corp.com",
        password="ValidPassword123!",
        full_name="Report User",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()

    token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": str(user.role), "email": user.email},
    )
    headers = {"Authorization": f"Bearer {token}"}

    create_resp = client.post(
        "/api/v1/reports",
        headers=headers,
        json={
            "title": "Workspace Security Summary",
            "report_type": "custom",
            "report_format": "pdf",
            "scope_type": "workspace",
            "sections": [],
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    report = create_resp.json()
    assert report["generation_status"] == "ready"
    assert report["file_size_bytes"] > 0

    dl_resp = client.get(
        f"/api/v1/reports/{report['id']}/download",
        headers=headers,
    )
    assert dl_resp.status_code == 200
    assert dl_resp.content[:4] == b"%PDF"

    # CSV report downloaded with ?format=pdf should also stream valid PDF
    csv_resp = client.post(
        "/api/v1/reports",
        headers=headers,
        json={
            "title": "Daily CSV Summary",
            "report_type": "daily",
            "report_format": "csv",
            "scope_type": "workspace",
            "sections": [],
        },
    )
    assert csv_resp.status_code == 201, csv_resp.text
    csv_id = csv_resp.json()["id"]
    pdf_dl = client.get(
        f"/api/v1/reports/{csv_id}/download?format=pdf",
        headers=headers,
    )
    assert pdf_dl.status_code == 200
    assert pdf_dl.content[:4] == b"%PDF"
