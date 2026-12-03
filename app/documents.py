import io

from flask import (
    Blueprint,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from markupsafe import Markup, escape
from sqlalchemy import or_, select
from werkzeug.utils import secure_filename

from . import db
from .models import Document, User, assignments
from .security import audit, role_required
from .storage import (
    ALLOWED,
    MAX_SIZE_MB,
    UploadError,
    delete_file,
    load_file,
    mimetype,
    save_file,
    validate_upload,
)

bp = Blueprint("docs", __name__, url_prefix="/documentos")


@bp.context_processor
def upload_limits():
    """Datos para el texto de ayuda del formulario de subida."""
    return {"allowed_extensions": sorted(ALLOWED), "max_size_mb": MAX_SIZE_MB}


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


def can_view(user, doc):
    if user.role == "admin" or doc.owner_id == user.id:
        return True
    if doc.visibility == "publico":
        return True
    return user.role == "estudiante" and user in doc.assigned_to


def can_edit(user, doc):
    return user.role == "admin" or (user.role == "docente" and doc.owner_id == user.id)


def get_document(doc_id, check):
    """Carga el documento y corta con 403 si el usuario no tiene permiso sobre él."""
    doc = db.get_or_404(Document, doc_id)
    if not check(current_user, doc):
        abort(403)
    return doc


def highlight(title, term):
    """Escapa el título y luego marca el término; nada del usuario llega como HTML."""
    safe_title = escape(title)
    if not term:
        return safe_title
    safe_term = escape(term)
    return safe_title.replace(safe_term, Markup("<mark>%s</mark>") % term)


@bp.route("/")
@login_required
def list_documents():
    term = request.args.get("q", "").strip()[:100]
    query = visible_documents(current_user)
    if term:
        # El texto viaja como parámetro; se escapan los comodines de LIKE.
        pattern = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(Document.title.ilike(f"%{pattern}%", escape="\\"))
    docs = query.order_by(Document.created_at.desc()).all()
    rows = [(doc, highlight(doc.title, term)) for doc in docs]
    return render_template("docs/list.html", rows=rows, term=term)


@bp.route("/<int:doc_id>")
@login_required
def view_document(doc_id):
    doc = get_document(doc_id, can_view)
    owner = doc.owner.full_name
    file_url = url_for("docs.download_document", doc_id=doc.id)
    return render_template(
        "docs/view.html", doc=doc, owner=owner, file_url=file_url,
        editable=can_edit(current_user, doc),
    )


@bp.route("/<int:doc_id>/descargar")
@login_required
def download_document(doc_id):
    doc = get_document(doc_id, can_view)
    return send_file(
        io.BytesIO(load_file(doc.filename)),
        mimetype=mimetype(doc.original_name),
        as_attachment=True,
        download_name=doc.original_name,
    )


@bp.app_errorhandler(413)
def too_large(error):
    audit("subida_rechazada", f"más de {MAX_SIZE_MB} MB")
    return (
        render_template(
            "errors.html",
            title="Archivo demasiado grande",
            message=f"El límite es de {MAX_SIZE_MB} MB por archivo.",
        ),
        413,
    )


def _students():
    return User.query.filter_by(role="estudiante", active=True).order_by(User.full_name).all()


@bp.route("/nuevo", methods=["GET", "POST"])
@role_required("admin", "docente")
def new_document():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        visibility = request.form.get("visibility", "privado")
        if visibility not in ("publico", "privado"):
            visibility = "privado"
        upload = request.files.get("archivo")
        if not title or len(title) > 150 or upload is None or upload.filename == "":
            flash("El título (hasta 150 caracteres) y el archivo son obligatorios.", "danger")
            return render_template("docs/form.html", doc=None, students=_students()), 400
        original = secure_filename(upload.filename) or "archivo"
        data = upload.read()
        try:
            validate_upload(original, data)
        except UploadError as error:
            audit("subida_rechazada", f"{original}: {error}")
            flash(str(error), "danger")
            return render_template("docs/form.html", doc=None, students=_students()), 400
        else:
            stored = save_file(data)
            doc = Document(
                title=title,
                description=description[:2000],
                filename=stored,
                original_name=original,
                size=len(data),
                visibility=visibility,
                owner_id=current_user.id,
            )
            ids = request.form.getlist("assigned")
            doc.assigned_to = User.query.filter(User.id.in_(ids)).all()
            db.session.add(doc)
            db.session.commit()
            audit("documento_subido", f"id={doc.id} {original}")
            flash("Documento subido.", "success")
            return redirect(url_for("docs.view_document", doc_id=doc.id))
    return render_template("docs/form.html", doc=None, students=_students())


@bp.route("/<int:doc_id>/editar", methods=["GET", "POST"])
@login_required
def edit_document(doc_id):
    doc = get_document(doc_id, can_edit)
    if request.method == "POST":
        doc.title = request.form.get("title", doc.title).strip()
        doc.description = request.form.get("description", "").strip()
        doc.visibility = request.form.get("visibility", doc.visibility)
        ids = request.form.getlist("assigned")
        doc.assigned_to = User.query.filter(User.id.in_(ids)).all()
        db.session.commit()
        audit("documento_editado", f"id={doc.id}")
        flash("Documento actualizado.", "success")
        return redirect(url_for("docs.view_document", doc_id=doc.id))
    return render_template("docs/form.html", doc=doc, students=_students())


@bp.route("/<int:doc_id>/eliminar", methods=["POST"])
@login_required
def delete_document(doc_id):
    doc = get_document(doc_id, can_edit)
    delete_file(doc.filename)
    db.session.delete(doc)
    db.session.commit()
    audit("documento_eliminado", f"id={doc_id}")
    flash("Documento eliminado.", "info")
    return redirect(url_for("docs.list_documents"))
