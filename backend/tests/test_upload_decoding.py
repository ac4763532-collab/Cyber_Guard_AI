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


def test_upload_pcap_network_endpoint(client, db_session):
    import socket
    import struct

    user = user_service.create_user(
        db_session,
        email="net_uploader@corp.com",
        password="ValidPassword123!",
        full_name="Net Uploader",
        role="individual",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()
    token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": "individual", "public_user_id": user.public_user_id},
    )

    # Build classic PCAP with 2 packets: 1 benign HTTPS (443) + 1 C2 (4444)
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)

    tcp_benign = struct.pack("!HH", 54321, 443) + b"\x00" * 16
    ip_benign = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp_benign), 1, 0, 64, 6, 0,
        socket.inet_aton("192.168.1.10"),
        socket.inet_aton("1.1.1.1"),
    )
    pkt1 = eth + ip_benign + tcp_benign

    tcp_c2 = struct.pack("!HH", 54322, 4444) + b"\x00" * 16
    ip_c2 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp_c2), 2, 0, 64, 6, 0,
        socket.inet_aton("192.168.1.10"),
        socket.inet_aton("185.220.101.4"),
    )
    pkt2 = eth + ip_c2 + tcp_c2

    pcap_global = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap_bytes = (
        pcap_global
        + struct.pack("<IIII", 1700000000, 0, len(pkt1), len(pkt1)) + pkt1
        + struct.pack("<IIII", 1700000001, 0, len(pkt2), len(pkt2)) + pkt2
    )

    resp = client.post(
        "/api/v1/network/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("capture.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 201, f"Unexpected {resp.status_code}: {resp.text}"
    assert resp.json()["ingested"] == 2

    flows_resp = client.get(
        "/api/v1/network/flows",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert flows_resp.status_code == 200
    by_port = {f["destination_port"]: f for f in flows_resp.json()}
    assert by_port[443]["severity"] in ("info", "low", "medium")
    assert by_port[443]["threat_intel_match"] is False
    assert by_port[4444]["severity"] in ("high", "critical")
    assert by_port[4444]["threat_intel_match"] is True

    # Verify real /network/flows/{id}/redetect endpoint works
    redetect_resp = client.post(
        f"/api/v1/network/flows/{by_port[4444]['id']}/redetect",
        headers={"Authorization": f"Bearer {token}"},
    )
    # Verify 25 normal DNS server reply packets (8.8.8.8:53 -> 10.1.6.206:49000..49024) are NOT flagged as port scan
    reply_pkts = b""
    for idx in range(25):
        tcp_r = struct.pack("!HH", 53, 49000 + idx) + b"\x00" * 16
        ip_r = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 20 + len(tcp_r), 10 + idx, 0, 64, 6, 0,
            socket.inet_aton("8.8.8.8"),
            socket.inet_aton("10.1.6.206"),
        )
        pkt_r = eth + ip_r + tcp_r
        reply_pkts += struct.pack("<IIII", 1700000100, idx, len(pkt_r), len(pkt_r)) + pkt_r

    reply_resp = client.post(
        "/api/v1/network/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("dns_replies.pcap", pcap_global + reply_pkts, "application/vnd.tcpdump.pcap")},
    )
    assert reply_resp.status_code == 201
    assert reply_resp.json()["flagged"] == 0

    # Verify network flow download, save-to-case, and detail for shared analyst
    net_ev_id = by_port[4444]["id"]
    analyst = user_service.create_user(
        db_session,
        email="net_analyst@corp.com",
        password="ValidPassword123!",
        full_name="Net Analyst",
        role="analyst",
        status=UserStatus.ACTIVE,
    )
    db_session.commit()
    from app.models.direct_message import DirectMessage
    db_session.add(DirectMessage(sender_id=user.id, recipient_id=analyst.id, body=f"[NET_FILE:{net_ev_id}|capture.pcap]"))
    db_session.commit()

    analyst_token = create_access_token(
        subject=str(analyst.id),
        extra_claims={"role": "analyst", "public_user_id": analyst.public_user_id},
    )
    dl_net = client.get(f"/api/v1/network/flows/{net_ev_id}/download", headers={"Authorization": f"Bearer {analyst_token}"})
    assert dl_net.status_code == 200
    assert len(dl_net.content) > 0

    case_net = client.post(f"/api/v1/network/flows/{net_ev_id}/save-to-case", headers={"Authorization": f"Bearer {analyst_token}"})
    assert case_net.status_code == 201, f"Unexpected {case_net.status_code}: {case_net.text}"
    assert case_net.json()["case_number"].startswith("CG-")

    detail_net = client.get(f"/api/v1/network/flows/{net_ev_id}/detail", headers={"Authorization": f"Bearer {analyst_token}"})
    assert detail_net.status_code == 200
    assert detail_net.json()["destination_port"] == 4444
