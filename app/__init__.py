import os
import secrets

import click
from flask import Flask, render_template

from .extensions import csrf, db, login_manager


def create_app(config_object="config.Config"):
    app = Flask(__name__)
    app.config.from_object(config_object)

    if not app.config.get("SECRET_KEY") or not app.config.get("SECUREBANK_KEY"):
        raise RuntimeError("SECRET_KEY et SECUREBANK_KEY doivent être définies (python gen_key.py > .env)")

    if os.environ.get("TRUST_PROXY") == "1":       # derrière nginx : récupérer la vraie IP client pour l'audit
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Veuillez vous connecter."
    login_manager.session_protection = "strong"   # invalide la session si IP/User-Agent change

    from .models import User

    @login_manager.user_loader
    def load_user(uid):
        return db.session.get(User, int(uid))

    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .bank import bp as bank_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(bank_bp)
    app.register_blueprint(admin_bp, url_prefix="/admin")

    from flask_login import current_user
    from .rbac import has_permission

    @app.context_processor
    def inject_rbac():
        return {"has_perm": lambda p: has_permission(current_user, p)}

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        resp.headers["X-Frame-Options"] = "DENY"                    # anti-clickjacking
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cache-Control"] = "no-store"                  # pas de données bancaires en cache
        if app.config.get("SESSION_COOKIE_SECURE"):
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers.pop("Server", None)
        return resp

    # Pages d'erreur génériques : aucune trace technique n'est renvoyée au client
    for code in (400, 401, 403, 404, 413, 500):
        app.register_error_handler(code, lambda e, c=code: (render_template("error.html", code=c), c))

    _register_cli(app)
    return app


def _register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        db.create_all()
        click.echo("Base initialisée.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Crée 4 comptes de démonstration (un par rôle) avec des mots de passe aléatoires."""
        from .bank import new_account
        from .models import User
        db.create_all()
        click.echo("Comptes de démo (notez les mots de passe, ils ne seront plus affichés) :")
        for username, role, name in [("admin", "admin", "Admin Système"),
                                     ("agent1", "agent", "Conseiller Démo"),
                                     ("client1", "client", "Client Démo"),
                                     ("auditor1", "auditor", "Auditeur Démo")]:
            if User.query.filter_by(username=username).first():
                continue
            pwd = secrets.token_urlsafe(9) + "aA1!"
            u = User(username=username, role=role)
            u.full_name = name
            u.set_password(pwd)
            db.session.add(u)
            db.session.flush()
            if role == "client":
                new_account(u, "Compte courant", 50_000_00)
                new_account(u, "Épargne", 200_000_00)
            click.echo(f"  {username:<9} ({role:<7}) : {pwd}")
        db.session.commit()
