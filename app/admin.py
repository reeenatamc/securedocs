import re

from flask import Blueprint, flash, redirect, render_template, request, url_for

from . import db
from .models import ROLES, AuditLog, User
from .security import audit, password_problems, role_required, verify_chain

bp = Blueprint("admin", __name__, url_prefix="/admin")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,40}$")


def validate_user_form(form, new=True):
    errors = []
    if new and not USERNAME_RE.match(form.get("username", "")):
        errors.append("El usuario debe tener de 3 a 40 caracteres (a-z, 0-9, punto, guion).")
    if not EMAIL_RE.match(form.get("email", "")):
        errors.append("El correo no es válido.")
    if not 3 <= len(form.get("full_name", "").strip()) <= 120:
        errors.append("El nombre debe tener entre 3 y 120 caracteres.")
    if form.get("role") not in ROLES:
        errors.append("Rol no válido.")
    if new:
        errors.extend(password_problems(form.get("password", ""), form.get("username", "")))
    return errors


@bp.route("/usuarios")
@role_required("admin")
def users():
    all_users = User.query.order_by(User.username).all()
    return render_template("admin/users.html", users=all_users)


@bp.route("/usuarios/nuevo", methods=["GET", "POST"])
@role_required("admin")
def new_user():
    if request.method == "POST":
        errors = validate_user_form(request.form)
        if User.query.filter_by(username=request.form.get("username")).first():
            errors.append("Ese usuario ya existe.")
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            user = User(
                username=request.form["username"],
                email=request.form["email"],
                full_name=request.form["full_name"].strip(),
                role=request.form["role"],
            )
            user.set_password(request.form["password"])
            db.session.add(user)
            db.session.commit()
            audit("usuario_creado", f"{user.username} rol={user.role}")
            flash("Usuario creado.", "success")
            return redirect(url_for("admin.users"))
    return render_template("admin/user_form.html", user=None, roles=ROLES)


@bp.route("/usuarios/<int:user_id>/editar", methods=["GET", "POST"])
@role_required("admin")
def edit_user(user_id):
    user = db.get_or_404(User, user_id)
    if request.method == "POST":
        errors = validate_user_form(request.form, new=False)
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            user.email = request.form["email"]
            user.full_name = request.form["full_name"].strip()
            active = request.form.get("active") == "on"
            if user.role != request.form["role"] or user.active != active:
                user.rotate_session()
                audit(
                    "usuario_editado",
                    f"{user.username} rol {user.role}->{request.form['role']} activo={active}",
                )
            user.role = request.form["role"]
            user.active = active
            db.session.commit()
            flash("Usuario actualizado.", "success")
            return redirect(url_for("admin.users"))
    return render_template("admin/user_form.html", user=user, roles=ROLES)


@bp.route("/bitacora")
@role_required("admin")
def audit_log():
    entries = AuditLog.query.order_by(AuditLog.id.desc()).limit(200).all()
    intact, broken_id = verify_chain()
    return render_template(
        "admin/audit.html", entries=entries, intact=intact, broken_id=broken_id
    )
