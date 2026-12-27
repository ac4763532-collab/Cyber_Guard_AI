from app.models.enums import UserStatus
from app.services import user_service


def test_strict_portal_role_isolation_and_no_switch(client, db_session):
    indiv = user_service.create_user(
        db_session,
        email="iso_indiv@corp.com",
        password="ValidPassword123!",
        full_name="Individual User",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    analyst = user_service.create_user(
        db_session,
        email="iso_analyst@corp.com",
        password="ValidPassword123!",
        full_name="Analyst User",
        role="analyst",
        status=UserStatus.ACTIVE,
    )
    org = user_service.create_user(
        db_session,
        email="iso_org@corp.com",
        password="ValidPassword123!",
        full_name="Org User",
        role="organizer",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()

    # Cross-portal logins must be rejected with 403
    assert client.post("/api/v1/auth/login", json={"email": indiv.email, "password": "ValidPassword123!", "target_role": "analyst"}).status_code == 403
    assert client.post("/api/v1/auth/login", json={"email": indiv.email, "password": "ValidPassword123!", "target_role": "organizer"}).status_code == 403

    assert client.post("/api/v1/auth/login", json={"email": analyst.email, "password": "ValidPassword123!", "target_role": "individual"}).status_code == 403
    assert client.post("/api/v1/auth/login", json={"email": analyst.email, "password": "ValidPassword123!", "target_role": "organizer"}).status_code == 403

    assert client.post("/api/v1/auth/login", json={"email": org.email, "password": "ValidPassword123!", "target_role": "individual"}).status_code == 403
    assert client.post("/api/v1/auth/login", json={"email": org.email, "password": "ValidPassword123!", "target_role": "analyst"}).status_code == 403

    # Own-portal logins succeed and keep exact role
    r_indiv = client.post("/api/v1/auth/login", json={"email": indiv.email, "password": "ValidPassword123!", "target_role": "individual"})
    assert r_indiv.status_code == 200
    assert r_indiv.json()["user"]["role"] == "individual"

    r_analyst = client.post("/api/v1/auth/login", json={"email": analyst.email, "password": "ValidPassword123!", "target_role": "analyst"})
    assert r_analyst.status_code == 200
    assert r_analyst.json()["user"]["role"] == "analyst"

    r_org = client.post("/api/v1/auth/login", json={"email": org.email, "password": "ValidPassword123!", "target_role": "organizer"})
    assert r_org.status_code == 200
    assert r_org.json()["user"]["role"] == "organizer"

    # switch-role endpoint must be disabled
    token = r_indiv.json()["access_token"]
    sw = client.post(
        "/api/v1/auth/switch-role",
        headers={"Authorization": f"Bearer {token}"},
        json={"role": "analyst"},
    )
    assert sw.status_code == 403
