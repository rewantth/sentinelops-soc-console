"""End-to-end API tests driven through the Flask test client."""


def test_health_ok(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert body["alert_count"] >= 5


def test_index_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"<html" in response.data.lower()


def test_list_alerts(client):
    body = client.get("/api/alerts").get_json()
    assert "alerts" in body
    assert len(body["alerts"]) >= 5


def test_alert_filters_and_search(client, alert_id):
    # Search by a known alert id returns exactly that record.
    body = client.get(f"/api/alerts?search={alert_id}").get_json()
    ids = [a["alert_id"] for a in body["alerts"]]
    assert alert_id in ids
    # A nonsense search returns nothing.
    empty = client.get("/api/alerts?search=ZZZ-NO-MATCH-123").get_json()
    assert empty["alerts"] == []


def test_alert_detail_and_404(client, alert_id):
    assert client.get(f"/api/alerts/{alert_id}").status_code == 200
    assert client.get("/api/alerts/does-not-exist").status_code == 404


def test_classify_sets_mitre(client, alert_id):
    response = client.post(f"/api/classify/{alert_id}")
    assert response.status_code == 200
    alert = response.get_json()["alert"]
    assert alert["mitre_tactic"]
    assert alert["mitre_technique"]


def test_enrich_no_key_fallback(client, alert_id):
    body = client.post(f"/api/enrich/{alert_id}").get_json()
    assert body["status"] == "no_key"
    assert "not configured" in body["message"].lower()


def test_update_status_valid_and_invalid(client, alert_id):
    ok = client.post(f"/api/update_status/{alert_id}", json={"status": "investigating"})
    assert ok.status_code == 200
    assert ok.get_json()["alert"]["status"] == "investigating"

    bad = client.post(f"/api/update_status/{alert_id}", json={"status": "banana"})
    assert bad.status_code == 400


def test_close_sets_closed_at(client, alert_id):
    client.post(f"/api/update_status/{alert_id}", json={"status": "investigating"})
    body = client.post(f"/api/update_status/{alert_id}", json={"status": "closed"}).get_json()
    assert body["alert"]["status"] == "closed"
    assert body["alert"]["closed_at"]


def test_notes_are_saved_and_truncated(client, alert_id):
    long_note = "x" * 9000
    body = client.post(
        f"/api/update_notes/{alert_id}",
        json={"analyst_notes": long_note, "investigation_summary": "summary"},
    ).get_json()
    assert len(body["alert"]["analyst_notes"]) == 8000
    assert body["alert"]["investigation_summary"] == "summary"


def test_timeline_grows_with_actions(client, alert_id):
    client.post(f"/api/classify/{alert_id}")
    events = client.get(f"/api/timeline/{alert_id}").get_json()["timeline"]
    assert any("MITRE" in e["event_name"] for e in events)


def test_stats_shape(client):
    body = client.get("/api/stats").get_json()
    for key in ("total_alerts", "count_per_severity", "count_per_status", "mttd_formatted"):
        assert key in body
    assert set(body["count_per_status"]) == {"new", "investigating", "escalated", "closed"}


def test_sigma_rule_generation(client, alert_id):
    client.post(f"/api/classify/{alert_id}")
    body = client.get(f"/api/sigma/{alert_id}").get_json()
    yaml = body["sigma_yaml"]
    assert "title:" in yaml
    assert "detection:" in yaml
    assert "author:" in yaml


def test_playbook_toggle_progress(client, alert_id):
    before = client.get(f"/api/playbook/{alert_id}").get_json()
    if before["total_steps"] == 0:
        return  # alert type without a playbook; nothing to toggle
    toggled = client.post(f"/api/playbook/{alert_id}/1").get_json()
    assert toggled["step"]["completed"] is True
    assert toggled["progress_percent"] >= 0


def test_correlated_requires_id(client):
    assert client.get("/api/alerts/correlated/").status_code == 400


def test_shift_report(client):
    body = client.get("/api/reports/shift").get_json()
    assert body["period"] == "Last 8 hours"
    assert "by_severity" in body


def test_export_contains_metadata(client, alert_id):
    body = client.get(f"/api/export/{alert_id}").get_json()
    assert body["alert_metadata"]["alert_id"] == alert_id
    assert "raw_log" in body


def test_simulate_alert_creates_record(client):
    before = len(client.get("/api/alerts").get_json()["alerts"])
    response = client.post("/api/simulate_alert")
    assert response.status_code == 201
    after = len(client.get("/api/alerts").get_json()["alerts"])
    assert after == before + 1
