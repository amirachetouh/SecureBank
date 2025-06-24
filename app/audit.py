import hashlib

from flask import has_request_context, request
from flask_login import current_user

from .extensions import db
from .models import AuditLog, utcnow


def _compute_hash(e: AuditLog) -> str:
    payload = "|".join(str(x) for x in (
        e.prev_hash, e.ts.isoformat(), e.user_id, e.username, e.action, e.target, e.ip, e.success))
    return hashlib.sha256(payload.encode()).hexdigest()


def log_event(action, target=None, success=True, user=None, commit=True):
    if user is None and has_request_context() and current_user and current_user.is_authenticated:
        user = current_user
    last = AuditLog.query.order_by(AuditLog.id.desc()).first()
    e = AuditLog(
        ts=utcnow(),
        user_id=getattr(user, "id", None),
        username=getattr(user, "username", None),
        action=action,
        target=(str(target)[:255] if target is not None else None),
        ip=request.remote_addr if has_request_context() else None,
        success=success,
        prev_hash=last.hash if last else "0" * 64,
    )
    e.hash = _compute_hash(e)
    db.session.add(e)
    if commit:
        db.session.commit()
    return e


def verify_chain():
    """Retourne (True, None) si la chaîne est intacte, sinon (False, id_fautif)."""
    prev = "0" * 64
    for e in AuditLog.query.order_by(AuditLog.id).all():
        if e.prev_hash != prev or _compute_hash(e) != e.hash:
            return False, e.id
        prev = e.hash
    return True, None
