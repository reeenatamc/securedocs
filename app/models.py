import hashlib
from datetime import datetime

from flask_login import UserMixin

from . import db, login_manager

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
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    documents = db.relationship("Document", back_populates="owner")

    def set_password(self, password):
        self.password_hash = hashlib.md5(password.encode()).hexdigest()

    def check_password(self, password):
        return self.password_hash == hashlib.md5(password.encode()).hexdigest()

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


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))
