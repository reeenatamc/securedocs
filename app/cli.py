import click
import pyotp
import segno

from . import db
from .models import Document, User

DEMO_USERS = [
    ("admin", "admin@securedocs.local", "Administración Facultad", "admin", "Admin#SecureDocs26"),
    ("docente", "dtorres@securedocs.local", "Diana Torres", "docente", "Docente#SecureDocs26"),
    ("docente2", "mvega@securedocs.local", "Marco Vega", "docente", "Docente2#SecureDocs26"),
    ("estudiante", "lcastro@securedocs.local", "Luis Castro", "estudiante", "Estudiante#SecureDocs26"),
]

DEMO_DOCS = [
    ("Reglamento de titulación 2026", "Documento oficial de la facultad.", "publico", "admin"),
    ("Sílabo Seguridad de la Información", "Sílabo del periodo oct 2026 a feb 2027.", "publico", "docente"),
    ("Banco de preguntas examen bimestral", "No compartir con estudiantes.", "privado", "docente"),
    ("Notas parciales paralelo A", "Calificaciones internas.", "privado", "docente2"),
    ("Guía de laboratorio 3", "Asignada al estudiante de prueba.", "privado", "docente"),
]


def seed_demo():
    from .documents import save_file

    users = {}
    for username, email, name, role, password in DEMO_USERS:
        user = User(username=username, email=email, full_name=name, role=role)
        user.set_password(password)
        user.totp_secret = pyotp.random_base32()
        db.session.add(user)
        users[username] = user
    db.session.flush()

    for i, (title, desc, visibility, owner) in enumerate(DEMO_DOCS, start=1):
        content = f"{title}\n\n{desc}\n".encode()
        name = f"documento_{i}.txt"
        stored = save_file(name, content)
        doc = Document(
            title=title,
            description=desc,
            filename=stored,
            original_name=name,
            size=len(content),
            visibility=visibility,
            owner_id=users[owner].id,
        )
        if title.startswith("Guía"):
            doc.assigned_to = [users["estudiante"]]
        db.session.add(doc)
    db.session.commit()


def register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        """Crea la base de datos y carga los usuarios de demostración."""
        db.drop_all()
        db.create_all()
        seed_demo()
        click.echo("Base de datos creada con usuarios de demostración.")

    @app.cli.command("totp")
    @click.argument("username")
    def show_totp(username):
        """Muestra el secreto TOTP y el QR de un usuario (solo para la demo)."""
        user = User.query.filter_by(username=username).first()
        if user is None:
            raise click.ClickException("No existe ese usuario.")
        uri = pyotp.TOTP(user.totp_secret).provisioning_uri(
            name=user.email, issuer_name="SecureDocs"
        )
        click.echo(f"Secreto: {user.totp_secret}")
        click.echo(f"URI: {uri}")
        click.echo(f"Código actual: {pyotp.TOTP(user.totp_secret).now()}")
        segno.make(uri).terminal(compact=True)
