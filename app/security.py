"""Controles de seguridad compartidos por los blueprints."""
from functools import wraps

from flask import abort
from flask_login import current_user, login_required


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
