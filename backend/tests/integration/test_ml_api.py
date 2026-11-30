from app.models import ModelPerformance
from tests.integration.test_detection_pipeline import attack_browser, attack_network


class TestAccessControl:
    def test_status_is_readable_by_any_user_but_training_is_admin_only(self, client, make_headers):
        viewer, analyst = make_headers("viewer"), make_headers("analyst")
        assert client.get("/api/ml/status").status_code == 401
        assert client.get("/api/ml/status", headers=viewer).status_code == 200
        assert client.post("/api/ml/train", json={}, headers=analyst).status_code == 403
        assert client.post("/api/ml/activate", json={"version": "v20250101T000000Z-s1"}, headers=analyst).status_code == 403

    def test_training_parameters_are_validated(self, client, make_headers):
        admin = make_headers("admin")
        assert client.post("/api/ml/train", json={"samples_per_family": 5}, headers=admin).status_code == 422
        assert client.post("/api/ml/train", json={"samples_per_family": 100000}, headers=admin).status_code == 422
        assert client.post("/api/ml/train", json={"seed": -1}, headers=admin).status_code == 422
        assert client.post("/api/ml/train", json={"unknown": 1}, headers=admin).status_code == 422

    def test_invalid_version_formats_rejected(self, client, make_headers):
        viewer, admin = make_headers("viewer"), make_headers("admin")
        assert client.get("/api/ml/evaluation?version=../../secret", headers=viewer).status_code == 422
        assert client.post("/api/ml/activate", json={"version": "nope"}, headers=admin).status_code == 422
        assert client.post("/api/ml/activate", json={"version": "v20250101T000000Z-s1"}, headers=admin).status_code == 404


class TestWithoutModel:
    def test_status_and_evaluation_when_nothing_trained(self, client, make_headers):
        viewer = make_headers("viewer")
        status = client.get("/api/ml/status", headers=viewer).json()
        assert status["active_version"] is None and status["versions"] == [] and "SYNTHETIC" in status["warning"]
        assert client.get("/api/ml/evaluation", headers=viewer).status_code == 404

    def test_detection_works_without_model_and_says_so(self, client, make_headers):
        body = client.post("/api/events/browser", json=attack_browser(), headers=make_headers("analyst")).json()
        assert body["detection"]["model_prediction"] is None
        assert body["detection"]["explanation"]["ml"] == {"status": "no_active_model"}


class TestTrainingEndpoint:
    def test_train_records_synthetic_metrics_activates_and_enables_predictions(self, client, make_headers, db_session):
        admin, analyst = make_headers("admin"), make_headers("analyst")
        response = client.post("/api/ml/train", json={"seed": 3, "samples_per_family": 50}, headers=admin)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["activated"] is True and "SYNTHETIC" in body["disclaimer"]
        assert set(body["metrics_test_unseen"]) >= {"random_forest", "isolation_forest", "combined", "rule_based_default"}

        rows = db_session.query(ModelPerformance).all()
        assert len(rows) == 10 and all(r.is_synthetic_data for r in rows)
        assert any(r.model_name == f"random_forest|test_unseen|{body['version']}" for r in rows)

        status = client.get("/api/ml/status", headers=analyst).json()
        assert status["active_version"] == body["version"] and status["versions"][0]["active"] is True
        evaluation = client.get("/api/ml/evaluation", headers=analyst).json()
        assert evaluation["version"] == body["version"] and evaluation["is_synthetic"] is True
        assert client.get(f"/api/ml/evaluation?version={body['version']}", headers=analyst).status_code == 200

        detection = client.post("/api/events/browser", json=attack_browser(), headers=analyst).json()["detection"]
        assert detection["model_prediction"] is not None
        assert detection["explanation"]["ml"]["model_version"] == body["version"]
        assert detection["explanation"]["score_type"] == "rule_based_suspicion_score"


class TestPredictEndpoint:
    def test_predict_returns_rule_and_ml_views_without_creating_detections(self, client, make_headers, active_model, db_session):
        analyst = make_headers("analyst")
        client.post("/api/events/network?analyze=false", json=attack_network(), headers=analyst)
        event = client.post("/api/events/browser?analyze=false", json=attack_browser(), headers=analyst).json()
        result = client.post("/api/ml/predict", json={"event_type": "browser", "event_id": event["id"]}, headers=analyst)
        assert result.status_code == 200
        body = result.json()
        assert body["rule_level"] in ("low", "moderate", "high", "critical")
        assert body["ml"]["model_version"] == active_model["version"] and 0 <= body["ml"]["rf_probability"] <= 1
        assert len(body["correlated_events"]["network"]) == 1
        from app.models import Detection
        assert db_session.query(Detection).count() == 0

    def test_predict_permissions_and_errors(self, client, make_headers, active_model):
        body = {"event_type": "browser", "event_id": 1}
        assert client.post("/api/ml/predict", json=body, headers=make_headers("viewer")).status_code == 403
        assert client.post("/api/ml/predict", json=body, headers=make_headers("analyst")).status_code == 404

    def test_predict_without_model_returns_null_ml(self, client, make_headers):
        analyst = make_headers("analyst")
        event = client.post("/api/events/browser?analyze=false", json=attack_browser(), headers=analyst).json()
        body = client.post("/api/ml/predict", json={"event_type": "browser", "event_id": event["id"]}, headers=analyst).json()
        assert body["ml"] is None

    def test_ml_failure_does_not_break_detection(self, client, make_headers, active_model, monkeypatch):
        def boom(*args, **kwargs):
            raise RuntimeError("model exploded")

        monkeypatch.setattr("app.ml.predictor.Predictor.predict", boom)
        body = client.post("/api/events/browser", json=attack_browser(), headers=make_headers("analyst")).json()
        assert body["detection_status"] == "completed"
        assert body["detection"]["model_prediction"] is None
        assert body["detection"]["explanation"]["ml"] == {"status": "no_active_model"}

    def test_activate_switches_version(self, client, make_headers, active_model):
        admin = make_headers("admin")
        response = client.post("/api/ml/activate", json={"version": active_model["version"]}, headers=admin)
        assert response.status_code == 200 and response.json()["active_version"] == active_model["version"]
