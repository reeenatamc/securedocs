import re

import pyotp
import pytest

from app import create_app, db
from app.cli import DEMO_USERS, seed_demo
from app.models import User

PASSWORDS = {u[0]: u[4] for u in DEMO_USERS}
SECRETS = {u[0]: pyotp.random_base32() for u in DEMO_USERS}

CSRF_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')


@pytest.fixture
def app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "clave-solo-para-pruebas",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "FILE_ENCRYPTION_KEY": "0" * 64,
        }
    )
    with app.app_context():
        db.create_all()
        seed_demo()
        for user in User.query.all():
            user.totp_secret = SECRETS[user.username]
            user.totp_confirmed = True
        db.session.commit()
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(response):
    """Devuelve el token CSRF del formulario, o None si la página no lo tiene."""
    match = CSRF_RE.search(response.get_data(as_text=True))
    return match.group(1) if match else None


def post_form(client, url, data, token_url=None, **kwargs):
    token = csrf(client.get(token_url or url))
    if token:
        data = dict(data, csrf_token=token)
    return client.post(url, data=data, **kwargs)


def password_step(client, username, password=None):
    return post_form(
        client, "/login", {"username": username, "password": password or PASSWORDS[username]}
    )


def login(client, username):
    password_step(client, username)
    code = pyotp.TOTP(SECRETS[username]).now()
    return post_form(client, "/mfa", {"code": code})
