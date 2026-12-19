from fastapi.testclient import TestClient


def test_api_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_STATE", str(tmp_path))
    from triage import api
    api._engines.clear()
    c = TestClient(api.app)
    assert c.get("/").status_code == 200
    assert len(c.get("/api/cases").json()) >= 8
    r = c.post("/api/triage/case/C02_regression_checkout").json()
    rb = next(a for a in r["actions"] if a["kind"] == "rollback_deploy")
    assert rb["status"] == "pending_approval"
    bad = c.post(f'/api/runs/{r["run_id"]}/actions/{rb["id"]}/decision', json={"approve": True, "approver": "agent"})
    assert bad.status_code == 409
    ok = c.post(f'/api/runs/{r["run_id"]}/actions/{rb["id"]}/decision', json={"approve": True, "approver": "alice", "note": "ok"})
    assert ok.status_code == 200
    assert next(a for a in ok.json()["actions"] if a["id"] == rb["id"])["status"] == "approved_executed"
    assert c.post(f'/api/runs/{r["run_id"]}/actions/{rb["id"]}/decision', json={"approve": True, "approver": "alice"}).status_code == 409
    assert len(c.get(f'/api/runs/{r["run_id"]}/trace').json()) > 5
