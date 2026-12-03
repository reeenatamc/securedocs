import hmac
import math
import time

import pyotp
import segno
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from . import db
from .models import Document, User
from .security import (
    audit,
    burn_hash_time,
    client_ip,
    lockout_remaining,
    password_problems,
    record_attempt,
)

bp = Blueprint("auth", __name__)

GENERIC_ERROR = "Usuario o contraseña incorrectos."
PENDING_TTL = 300  # segundos para escribir el código TOTP después de la contraseña


def _pending_user():
    """Usuario que ya pasó la contraseña y espera el segundo factor."""
    data = session.get("pre_mfa")
    if not data or time.time() - data["at"] > PENDING_TTL:
        session.pop("pre_mfa", None)
        return None
    user = db.session.get(User, data["uid"])
    return user if user is not None and user.active else None


def _verify_totp(user, code):
    """Acepta el código actual o el de la ventana vecina, y nunca el mismo dos veces."""
    totp = pyotp.TOTP(user.totp_secret)
    now = time.time()
    for drift in (0, -1, 1):
        when = now + drift * totp.interval
        if hmac.compare_digest(totp.at(when), code):
            counter = int(when // totp.interval)
            if user.totp_last_counter and counter <= user.totp_last_counter:
                return False
            user.totp_last_counter = counter
            db.session.commit()
            return True
    return False


def _finish_login(user):
    record_attempt(user.username, client_ip(), success=True)
    audit("login_ok", user=user)
    session.clear()
    login_user(user)
    session["last_seen"] = time.time()
    return redirect(url_for("auth.panel"))


def _mfa_failed(user):
    record_attempt(user.username, client_ip(), success=False)
    audit("mfa_fallido", user=user)
    if lockout_remaining(user.username, client_ip()):
        session.clear()
        flash("Cuenta bloqueada temporalmente por intentos fallidos.", "danger")
        return redirect(url_for("auth.login"))
    flash("Código incorrecto.", "danger")
    return None


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        ip = client_ip()

        remaining = lockout_remaining(username, ip)
        if remaining:
            minutes = math.ceil(remaining / 60)
            audit("login_bloqueado", f"usuario={username}", username=username)
            flash(
                f"Cuenta bloqueada temporalmente por intentos fallidos. "
                f"Intenta de nuevo en {minutes} min.",
                "danger",
            )
            return render_template("auth/login.html", username=username), 429

        user = User.query.filter_by(username=username).first()
        if user is None:
            burn_hash_time(password)
            valid = False
        else:
            valid = user.check_password(password) and user.active
        if not valid:
            record_attempt(username, ip, success=False)
            audit("login_fallido", f"usuario={username}", username=username)
            flash(GENERIC_ERROR, "danger")
            return render_template("auth/login.html", username=username), 401

        # La sesión solo queda iniciada después del segundo factor.
        session.clear()
        session["pre_mfa"] = {"uid": user.id, "at": time.time()}
        if not user.totp_confirmed:
            return redirect(url_for("auth.mfa_setup"))
        return redirect(url_for("auth.mfa"))

    return render_template("auth/login.html")


@bp.route("/mfa", methods=["GET", "POST"])
def mfa():
    user = _pending_user()
    if user is None:
        flash("Inicia sesión para continuar.", "info")
        return redirect(url_for("auth.login"))
    if not user.totp_confirmed:
        return redirect(url_for("auth.mfa_setup"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if _verify_totp(user, code):
            return _finish_login(user)
        blocked = _mfa_failed(user)
        if blocked:
            return blocked
    return render_template("auth/mfa.html")


@bp.route("/mfa/configurar", methods=["GET", "POST"])
def mfa_setup():
    user = _pending_user()
    if user is None:
        flash("Inicia sesión para continuar.", "info")
        return redirect(url_for("auth.login"))
    if user.totp_confirmed:
        return redirect(url_for("auth.mfa"))
    if not user.totp_secret:
        user.totp_secret = pyotp.random_base32()
        db.session.commit()

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if _verify_totp(user, code):
            user.totp_confirmed = True
            db.session.commit()
            flash("Segundo factor activado.", "success")
            return _finish_login(user)
        blocked = _mfa_failed(user)
        if blocked:
            return blocked

    uri = pyotp.TOTP(user.totp_secret).provisioning_uri(
        name=user.email, issuer_name="SecureDocs"
    )
    qr = segno.make(uri).svg_data_uri(scale=5)
    return render_template("auth/mfa_setup.html", qr=qr, secret=user.totp_secret)


@bp.route("/logout")
def logout():
    if current_user.is_authenticated:
        audit("logout")
        current_user.rotate_session()
        db.session.commit()
    logout_user()
    session.clear()
    flash("Sesión cerrada.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/panel")
@login_required
def panel():
    stats = {
        "documentos": Document.query.count(),
        "mios": Document.query.filter_by(owner_id=current_user.id).count(),
        "usuarios": User.query.count(),
    }
    return render_template("panel.html", stats=stats)


@bp.route("/cambiar-clave", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        confirm = request.form.get("confirm", "")
        if not current_user.check_password(current):
            flash("La contraseña actual no coincide.", "danger")
        elif new != confirm:
            flash("Las contraseñas nuevas no coinciden.", "danger")
        elif password_problems(new, current_user.username):
            for problem in password_problems(new, current_user.username):
                flash(problem, "danger")
        else:
            user = current_user._get_current_object()
            user.set_password(new)
            user.rotate_session()
            db.session.commit()
            # Las demás sesiones abiertas de esta cuenta quedan invalidadas.
            login_user(user)
            session["last_seen"] = time.time()
            audit("clave_cambiada")
            flash("Contraseña actualizada.", "success")
            return redirect(url_for("auth.panel"))
    return render_template("auth/password.html")
