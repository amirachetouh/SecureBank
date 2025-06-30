"""Contrôle d'accès basé sur les rôles (RBAC).

Principe du moindre privilège : chaque rôle reçoit uniquement les permissions
dont il a besoin. Les routes vérifient une *permission*, jamais un nom de rôle,
ce qui permet de modifier la matrice sans toucher au code des routes.
"""
from functools import wraps

from flask import abort
from flask_login import current_user

ADMIN, AGENT, CLIENT, AUDITOR = "admin", "agent", "client", "auditor"
ROLES = (ADMIN, AGENT, CLIENT, AUDITOR)

PERMISSIONS = {
    ADMIN: {
        "users:manage", "audit:read", "accounts:read_all",
    },
    AGENT: {                       # conseiller bancaire
        "accounts:read_all", "accounts:create", "transactions:create_any",
    },
    CLIENT: {
        "accounts:read_own", "transactions:create_own",
    },
    AUDITOR: {                     # lecture seule, contrôle interne
        "audit:read", "accounts:read_all",
    },
}
# Remarque : l'admin gère les utilisateurs mais ne peut PAS faire de virements
# (séparation des tâches / segregation of duties).


def has_permission(user, perm: str) -> bool:
    return bool(user and user.is_authenticated and perm in PERMISSIONS.get(user.role, set()))


def permission_required(*perms):
    """Décorateur : l'utilisateur doit posséder AU MOINS une des permissions."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if not any(has_permission(current_user, p) for p in perms):
                from .audit import log_event
                log_event("access_denied", target=view.__name__, success=False)
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
