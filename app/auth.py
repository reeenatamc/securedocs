import math

import pyotp
import segno
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from . import db
from .models import Document, User
from .security import (
    burn_hash_time,
    client_ip,
    lockout_remaining,
    password_problems,
    record_attempt,
)

bp = Blueprint("auth", __name__)

GENERIC_ERROR = "Usuario o contraseña incorrectos."


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        ip = client_ip()

        remaining = lockout_remaining(username, ip)
        if remaining:
            minutes = math.ceil(remaining / 60)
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
            flash(GENERIC_ERROR, "danger")
            return render_template("auth/login.html", username=username), 401

        record_attempt(username, ip, success=True)
        login_user(user)
        if not user.totp_confirmed:
            return redirect(url_for("auth.mfa_setup"))
        return redirect(url_for("auth.mfa"))

    return render_template("auth/login.html")


@bp.route("/mfa", methods=["GET", "POST"])
@login_required
def mfa():
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if pyotp.TOTP(current_user.totp_secret).verify(code):
            session["mfa_ok"] = True
            return redirect(url_for("auth.panel"))
        flash("Código incorrecto.", "danger")
    return render_template("auth/mfa.html")


@bp.route("/mfa/configurar", methods=["GET", "POST"])
@login_required
def mfa_setup():
    user = current_user
    if not user.totp_secret:
        user.totp_secret = pyotp.random_base32()
        db.session.commit()

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if pyotp.TOTP(user.totp_secret).verify(code):
            user.totp_confirmed = True
            db.session.commit()
            session["mfa_ok"] = True
            flash("Segundo factor activado.", "success")
            return redirect(url_for("auth.panel"))
        flash("Código incorrecto.", "danger")

    uri = pyotp.TOTP(user.totp_secret).provisioning_uri(
        name=user.email, issuer_name="SecureDocs"
    )
    qr = segno.make(uri).svg_data_uri(scale=5)
    return render_template("auth/mfa_setup.html", qr=qr, secret=user.totp_secret)


@bp.route("/logout")
def logout():
    logout_user()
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
            current_user.set_password(new)
            db.session.commit()
            flash("Contraseña actualizada.", "success")
            return redirect(url_for("auth.panel"))
    return render_template("auth/password.html")
