from datetime import datetime
from sqlalchemy.orm import Session
from app.models.entities import NotificationPreference, NotificationDelivery


def queue_deduplicated_notifications(db: Session, event_type: str, project_id: str, message: str):
    preferences = db.query(NotificationPreference).filter(
        NotificationPreference.project_id == project_id,
        NotificationPreference.event_type == event_type,
        NotificationPreference.enabled.is_(True),
    ).all()
    for preference in preferences:
        recent = db.query(NotificationDelivery).filter(
            NotificationDelivery.preference_id == preference.preference_id,
            NotificationDelivery.event_type == event_type,
            NotificationDelivery.delivery_status.in_(("Queued", "Delivered")),
        ).order_by(NotificationDelivery.delivery_timestamp.desc()).first()
        if recent:
            age_minutes = (datetime.utcnow() - recent.delivery_timestamp).total_seconds() / 60
            if age_minutes < preference.deduplication_window_minutes:
                continue
        delivery = NotificationDelivery(
            delivery_id=f"NFD-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{preference.preference_id[-6:]}",
            preference_id=preference.preference_id,
            project_id=project_id,
            event_type=event_type,
            message=message,
            delivery_status="Queued",
        )
        db.add(delivery)
    db.commit()
