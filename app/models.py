import hashlib
import secrets
from datetime import datetime

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from flask_login import UserMixin

from . import db, login_manager

# Argon2id con los parámetros por defecto de argon2-cffi (RFC 9106, perfil de baja memoria).
hasher = PasswordHasher()

ROLES = {
    "admin": "Administrador",
    "docente": "Docente",
    "estudiante": "Estudiante",
}


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="estudiante")
    active = db.Column(db.Boolean, nullable=False, default=True)
    totp_secret = db.Column(db.String(64))
    totp_confirmed = db.Column(db.Boolean, nullable=False, default=False)
    totp_last_counter = db.Column(db.Integer)
    session_token = db.Column(
        db.String(64), unique=True, index=True, default=lambda: secrets.token_hex(32)
    )
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    documents = db.relationship("Document", back_populates="owner")

    def set_password(self, password):
        self.password_hash = hasher.hash(password)

    def check_password(self, password):
        try:
            hasher.verify(self.password_hash, password)
        except (VerificationError, InvalidHashError):
            return False
        if hasher.check_needs_rehash(self.password_hash):
            self.set_password(password)
        return True

    def get_id(self):
        # La cookie guarda este token y no el id; al rotarlo, las sesiones viejas dejan de valer.
        return self.session_token

    def rotate_session(self):
        self.session_token = secrets.token_hex(32)

    @property
    def role_name(self):
        return ROLES.get(self.role, self.role)

    @property
    def is_active(self):
        return self.active


assignments = db.Table(
    "assignments",
    db.Column("document_id", db.Integer, db.ForeignKey("documents.id"), primary_key=True),
    db.Column("user_id", db.Integer, db.ForeignKey("users.id"), primary_key=True),
)


class Document(db.Model):
    __tablename__ = "documents"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, default="")
    filename = db.Column(db.String(255), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)
    size = db.Column(db.Integer, default=0)
    visibility = db.Column(db.String(10), nullable=False, default="privado")
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    owner = db.relationship("User", back_populates="documents")
    assigned_to = db.relationship("User", secondary=assignments)


class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), index=True, nullable=False)
    ip = db.Column(db.String(45), index=True, nullable=False)
    success = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, index=True, default=datetime.utcnow)


class AuditLog(db.Model):
    """Bitácora encadenada: cada registro guarda el hash del anterior."""

    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False)
    user_id = db.Column(db.Integer)
    username = db.Column(db.String(80), default="")
    action = db.Column(db.String(40), nullable=False)
    detail = db.Column(db.String(500), default="")
    ip = db.Column(db.String(45), default="")
    prev_hash = db.Column(db.String(64), nullable=False)
    hash = db.Column(db.String(64), nullable=False)

    def compute_hash(self):
        payload = "|".join(
            [
                self.prev_hash,
                self.created_at.isoformat(),
                str(self.user_id or ""),
                self.username or "",
                self.action,
                self.detail or "",
                self.ip or "",
            ]
        )
        return hashlib.sha256(payload.encode()).hexdigest()


@login_manager.user_loader
def load_user(token):
    user = User.query.filter_by(session_token=token).first()
    return user if user is not None and user.active else None
