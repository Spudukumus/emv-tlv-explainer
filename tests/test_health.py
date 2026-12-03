from fastapi.testclient import TestClient

from emv_tlv_explainer.app import app


def test_health_reports_ok():
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
