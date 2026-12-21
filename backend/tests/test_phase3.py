from fastapi.testclient import TestClient

from backend.api.main import app

client = TestClient(app)


def test_history_crud_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "test_soc.db"))
    monkeypatch.setenv("LLM_PROVIDER", "none")

    # 1. Analyze a sample -> automatically saved to SQLite
    analyze_resp = client.post("/analyze/sample/linux_auth.log")
    assert analyze_resp.status_code == 200
    payload = analyze_resp.json()
    run_id = payload["run_id"]
    assert run_id and run_id.startswith("RUN-")

    # 2. List history includes the new run
    list_resp = client.get("/history")
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert any(item["id"] == run_id for item in items)

    # 3. Fetch full record back
    detail_resp = client.get(f"/history/{run_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["filename"] == "linux_auth.log"
    assert detail["status"] == "open"
    assert detail["payload"]["run_id"] == run_id

    # 4. Update triage status and analyst notes
    patch_resp = client.patch(
        f"/history/{run_id}",
        json={"status": "investigating", "notes": "Escalated to Tier-2 analyst."},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"
    assert patch_resp.json()["notes"] == "Escalated to Tier-2 analyst."

    # 5. Invalid status rejected by Pydantic (422)
    bad_patch = client.patch(f"/history/{run_id}", json={"status": "not_a_real_status"})
    assert bad_patch.status_code == 422

    # 6. Delete record and confirm 404 afterward
    del_resp = client.delete(f"/history/{run_id}")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
    assert client.get(f"/history/{run_id}").status_code == 404
