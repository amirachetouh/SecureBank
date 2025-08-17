import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app  # noqa: E402
from app.bank import new_account  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import User  # noqa: E402

PWD = "Str0ng!Passw0rd"


@pytest.fixture
def app():
    app = create_app("config.TestConfig")
    with app.app_context():
        db.create_all()
        for name, role in [("admin", "admin"), ("agent", "agent"), ("alice", "client"),
                           ("bob", "client"), ("audit", "auditor")]:
            u = User(username=name, role=role)
            u.full_name = name.title()
            u.set_password(PWD)
            db.session.add(u)
        db.session.flush()
        new_account(User.query.filter_by(username="alice").one(), "Courant", 100_000)   # 1000.00
        new_account(User.query.filter_by(username="bob").one(), "Courant", 50_000)      # 500.00
        db.session.commit()
        yield app
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username, password=PWD):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=True)
