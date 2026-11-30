from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.models import Alert, BrowserEvent, Detection, Domain, Investigation, NetworkEvent, User
from app.services import auth_service, event_service
from app.schemas.events import BrowserEventIn


def _domain(db, name="example.com"):
    domain = Domain(domain_name=name)
    db.add(domain)
    db.commit()
    return domain


def _browser_event(db):
    domain = _domain(db)
    event = BrowserEvent(domain_id=domain.id, page_origin="https://example.com")
    db.add(event)
    db.commit()
    return event


def _detection(db, **kwargs):
    event = _browser_event(db)
    detection = Detection(browser_event_id=event.id, risk_score=60, risk_level="high", **kwargs)
    db.add(detection)
    db.commit()
    return detection


class TestConstraints:
    def test_invalid_role_rejected(self, db_session):
        db_session.add(User(username="u", email="u@example.com", password_hash="x", role="superuser"))
        with pytest.raises(IntegrityError):
            db_session.commit()

    def test_duplicate_domain_rejected(self, db_session):
        _domain(db_session)
        db_session.add(Domain(domain_name="example.com"))
        with pytest.raises(IntegrityError):
            db_session.commit()

    def test_detection_needs_exactly_one_event(self, db_session):
        db_session.add(Detection(risk_score=10, risk_level="low"))
        with pytest.raises(IntegrityError):
            db_session.commit()

    def test_detection_with_two_events_rejected(self, db_session):
        browser = _browser_event(db_session)
        network = NetworkEvent(source="a", destination="b", protocol="TCP")
        db_session.add(network)
        db_session.commit()
        db_session.add(Detection(browser_event_id=browser.id, network_event_id=network.id, risk_score=1, risk_level="low"))
        with pytest.raises(IntegrityError):
            db_session.commit()

    @pytest.mark.parametrize("score,level", [(101, "high"), (-1, "low"), (50, "extreme")])
    def test_risk_values_validated(self, db_session, score, level):
        event = _browser_event(db_session)
        db_session.add(Detection(browser_event_id=event.id, risk_score=score, risk_level=level))
        with pytest.raises(IntegrityError):
            db_session.commit()

    def test_foreign_keys_enforced(self, db_session):
        db_session.add(BrowserEvent(domain_id=999, page_origin="https://x.example"))
        with pytest.raises(IntegrityError):
            db_session.commit()


class TestRelationships:
    def test_cascade_delete_from_detection_to_investigation(self, db_session):
        detection = _detection(db_session)
        alert = Alert(detection_id=detection.id, title="t", severity="high")
        db_session.add(alert)
        db_session.commit()
        db_session.add(Investigation(alert_id=alert.id, analyst_notes="n"))
        db_session.commit()

        db_session.delete(detection)
        db_session.commit()
        assert db_session.scalar(select(Alert)) is None
        assert db_session.scalar(select(Investigation)) is None

    def test_detection_event_helpers(self, db_session):
        detection = _detection(db_session)
        assert detection.event_type == "browser"
        assert detection.event_id == detection.browser_event_id

    def test_datetimes_are_timezone_aware(self, db_session):
        event = _browser_event(db_session)
        db_session.expire_all()
        assert db_session.get(BrowserEvent, event.id).timestamp.tzinfo is not None


class TestServices:
    def test_duplicate_user_raises(self, db_session):
        auth_service.create_user(db_session, "alice", "alice@example.com", "long-enough-pass")
        with pytest.raises(auth_service.DuplicateUserError):
            auth_service.create_user(db_session, "alice2", "ALICE@example.com", "long-enough-pass")

    def test_authenticate(self, db_session):
        auth_service.create_user(db_session, "alice", "alice@example.com", "long-enough-pass")
        assert auth_service.authenticate(db_session, "alice", "long-enough-pass") is not None
        assert auth_service.authenticate(db_session, "alice", "wrong-password!!") is None
        assert auth_service.authenticate(db_session, "nobody", "long-enough-pass") is None

    def test_ingest_reuses_domain_and_updates_last_seen(self, db_session):
        first = datetime(2024, 1, 1, tzinfo=timezone.utc)
        second = datetime(2024, 1, 2, tzinfo=timezone.utc)
        event_service.ingest_browser_event(db_session, BrowserEventIn(page_origin="https://example.com", timestamp=first), None)
        event_service.ingest_browser_event(
            db_session,
            BrowserEventIn(page_origin="https://example.com/x", timestamp=second,
                           redirect_chain=[{"origin": "https://hop.example.net"}]),
            None,
        )
        domains = {d.domain_name: d for d in db_session.scalars(select(Domain))}
        assert set(domains) == {"example.com", "hop.example.net"}
        assert domains["example.com"].last_seen == second
        assert domains["example.com"].first_seen == first
