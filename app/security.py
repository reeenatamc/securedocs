"""Controles de seguridad compartidos por los blueprints."""
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import abort, flash, redirect, request, session, url_for
from flask_login import current_user, login_required, logout_user

from . import db
from .models import AuditLog, LoginAttempt, hasher

MAX_FAILURES = 5
IP_MAX_FAILURES = 20
WINDOW = timedelta(minutes=30)
DUMMY_HASH = hasher.hash("valor-de-relleno-para-igualar-tiempos")


COMMON_PASSWORDS = {
    "123456789012", "contraseña123", "password1234", "qwertyuiop12",
    "administrador", "utpl2026utpl", "securedocs123", "000000000000",
}


def password_problems(password, username=""):
    """Política según NIST SP 800-63B: longitud, lista de claves comunes y sin el usuario."""
    problems = []
    if len(password) < 12:
        problems.append("La contraseña debe tener al menos 12 caracteres.")
    if len(password) > 128:
        problems.append("La contraseña no puede pasar de 128 caracteres.")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("Esa contraseña es demasiado común.")
    if username and username.lower() in password.lower():
        problems.append("La contraseña no puede contener el nombre de usuario.")
    return problems


def role_required(*roles):
    """Exige sesión iniciada y uno de los roles indicados; si no, responde 403."""

    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def client_ip():
    return request.remote_addr or "desconocida"


def _lock_seconds(query, threshold):
    failures = query.count()
    if failures < threshold:
        return 0
    last = query.order_by(LoginAttempt.created_at.desc()).first().created_at
    minutes = min(2 ** (failures - threshold), 30)
    remaining = last + timedelta(minutes=minutes) - datetime.utcnow()
    return max(0, int(remaining.total_seconds()))


def lockout_remaining(username, ip):
    """Segundos de bloqueo pendientes. Cada fallo después del quinto duplica la espera."""
    since = datetime.utcnow() - WINDOW
    recent = LoginAttempt.query.filter(
        LoginAttempt.success.is_(False), LoginAttempt.created_at >= since
    )
    return max(
        _lock_seconds(recent.filter(LoginAttempt.username == username), MAX_FAILURES),
        _lock_seconds(recent.filter(LoginAttempt.ip == ip), IP_MAX_FAILURES),
    )


def record_attempt(username, ip, success):
    db.session.add(LoginAttempt(username=username, ip=ip, success=success))
    if success:
        LoginAttempt.query.filter_by(username=username, success=False).delete()
    db.session.commit()


def burn_hash_time(password):
    """Verifica contra un hash de relleno para que un usuario inexistente tarde lo mismo."""
    # El resultado se descarta a propósito; solo importa el tiempo que tarda.
    try:
        hasher.verify(DUMMY_HASH, password)
    except Exception:  # nosec B110
        pass


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

ERRORS = {
    403: ("Acceso denegado", "No tienes permiso para ver este recurso."),
    404: ("No encontrado", "El recurso que buscas no existe."),
    500: ("Error interno", "Ocurrió un error. Si se repite, avisa al administrador."),
}


GENESIS = "0" * 64


def audit(action, detail="", user=None, username=""):
    """Agrega un evento a la bitácora enlazándolo con el hash del anterior."""
    if user is None and current_user.is_authenticated:
        user = current_user
    last = AuditLog.query.order_by(AuditLog.id.desc()).first()
    entry = AuditLog(
        created_at=datetime.utcnow().replace(microsecond=0),
        user_id=user.id if user else None,
        username=user.username if user else username,
        action=action,
        detail=detail[:500],
        ip=client_ip(),
        prev_hash=last.hash if last else GENESIS,
    )
    entry.hash = entry.compute_hash()
    db.session.add(entry)
    db.session.commit()


def verify_chain():
    """Devuelve (True, None) si la cadena está intacta o (False, id) del primer registro alterado."""
    prev = GENESIS
    for entry in AuditLog.query.order_by(AuditLog.id):
        if entry.prev_hash != prev or entry.compute_hash() != entry.hash:
            return False, entry.id
        prev = entry.hash
    return True, None


def init_security(app):
    from flask import render_template
    from flask_wtf.csrf import CSRFError

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if current_user.is_authenticated:
            response.headers["Cache-Control"] = "no-store"
        return response

    def error_page(code):
        def handler(error):
            if code == 403:
                audit("acceso_denegado", f"{request.method} {request.path}")
            title, message = ERRORS[code]
            return render_template("errors.html", title=title, message=message), code

        return handler

    for code in ERRORS:
        app.register_error_handler(code, error_page(code))

    @app.errorhandler(CSRFError)
    def csrf_error(error):
        audit("csrf_rechazado", f"{request.method} {request.path}")
        return (
            render_template(
                "errors.html",
                title="Solicitud rechazada",
                message="El formulario expiró o no viene de esta aplicación. Recarga la página e inténtalo otra vez.",
            ),
            400,
        )

    @app.before_request
    def enforce_idle_timeout():
        if not current_user.is_authenticated:
            return None
        now = time.time()
        if now - session.get("last_seen", 0) > app.config["IDLE_TIMEOUT"]:
            audit("sesion_expirada")
            current_user.rotate_session()
            db.session.commit()
            logout_user()
            session.clear()
            flash("La sesión se cerró por inactividad.", "info")
            return redirect(url_for("auth.login"))
        session["last_seen"] = now
        return None
