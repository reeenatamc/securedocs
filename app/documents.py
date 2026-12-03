import os

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required
from markupsafe import Markup
from sqlalchemy import or_, select, text

from . import db
from .models import Document, User, assignments

bp = Blueprint("docs", __name__, url_prefix="/documentos")


def visible_documents(user):
    """Documentos que el usuario puede ver según su rol."""
    query = Document.query
    if user.role == "admin":
        return query
    if user.role == "docente":
        return query.filter(
            or_(Document.visibility == "publico", Document.owner_id == user.id)
        )
    assigned = select(assignments.c.document_id).where(assignments.c.user_id == user.id)
    return query.filter(
        or_(Document.visibility == "publico", Document.id.in_(assigned))
    )


def highlight(title, term):
    if not term:
        return Markup(title)
    return Markup(title.replace(term, f"<mark>{term}</mark>"))


def save_file(filename, data):
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], filename)
    with open(path, "wb") as fh:
        fh.write(data)
    return filename


@bp.route("/")
@login_required
def list_documents():
    term = request.args.get("q", "").strip()
    if term:
        sql = (
            "SELECT id FROM documents WHERE title LIKE '%" + term + "%' "
            "AND (visibility = 'publico' OR owner_id = " + str(current_user.id) + ")"
        )
        ids = [row[0] for row in db.session.execute(text(sql))]
        docs = Document.query.filter(Document.id.in_(ids)).all()
    else:
        docs = visible_documents(current_user).order_by(Document.created_at.desc()).all()
    rows = [(doc, highlight(doc.title, term)) for doc in docs]
    return render_template("docs/list.html", rows=rows, term=term)


@bp.route("/<int:doc_id>")
@login_required
def view_document(doc_id):
    doc = db.session.get(Document, doc_id)
    owner = doc.owner.full_name
    file_url = url_for("static", filename="uploads/" + doc.filename)
    return render_template("docs/view.html", doc=doc, owner=owner, file_url=file_url)


def _students():
    return User.query.filter_by(role="estudiante", active=True).order_by(User.full_name).all()


@bp.route("/nuevo", methods=["GET", "POST"])
@login_required
def new_document():
    if current_user.role not in ("admin", "docente"):
        abort(403)
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        visibility = request.form.get("visibility", "privado")
        upload = request.files.get("archivo")
        if not title or upload is None or upload.filename == "":
            flash("El título y el archivo son obligatorios.", "danger")
        else:
            data = upload.read()
            stored = save_file(upload.filename, data)
            doc = Document(
                title=title,
                description=description,
                filename=stored,
                original_name=upload.filename,
                size=len(data),
                visibility=visibility,
                owner_id=current_user.id,
            )
            ids = request.form.getlist("assigned")
            doc.assigned_to = User.query.filter(User.id.in_(ids)).all()
            db.session.add(doc)
            db.session.commit()
            flash("Documento subido.", "success")
            return redirect(url_for("docs.view_document", doc_id=doc.id))
    return render_template("docs/form.html", doc=None, students=_students())


@bp.route("/<int:doc_id>/editar", methods=["GET", "POST"])
@login_required
def edit_document(doc_id):
    if current_user.role not in ("admin", "docente"):
        abort(403)
    doc = db.session.get(Document, doc_id)
    if request.method == "POST":
        doc.title = request.form.get("title", doc.title).strip()
        doc.description = request.form.get("description", "").strip()
        doc.visibility = request.form.get("visibility", doc.visibility)
        ids = request.form.getlist("assigned")
        doc.assigned_to = User.query.filter(User.id.in_(ids)).all()
        db.session.commit()
        flash("Documento actualizado.", "success")
        return redirect(url_for("docs.view_document", doc_id=doc.id))
    return render_template("docs/form.html", doc=doc, students=_students())


@bp.route("/<int:doc_id>/eliminar", methods=["POST"])
@login_required
def delete_document(doc_id):
    if current_user.role not in ("admin", "docente"):
        abort(403)
    doc = db.session.get(Document, doc_id)
    db.session.delete(doc)
    db.session.commit()
    flash("Documento eliminado.", "info")
    return redirect(url_for("docs.list_documents"))
