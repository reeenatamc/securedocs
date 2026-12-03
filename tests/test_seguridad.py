"""Casos de prueba de seguridad CP-01 a CP-13.

Cada prueba reproduce un hallazgo de la revisión de v1.0 y debe pasar desde v2.0.
"""
import io
import os
import time

from conftest import PASSWORDS, login, password_step, post_form

from app import create_app, db
from app.models import Document, User

GENERIC = "Usuario o contraseña incorrectos"


def text(response):
    return response.get_data(as_text=True)


# CP-01 Mensaje genérico en el login (A07)
def test_cp01_login_no_revela_si_el_usuario_existe(client):
    r1 = password_step(client, "no_existe", "Cualquiera#2026")
    r2 = password_step(client, "estudiante", "Incorrecta#2026")
    assert GENERIC in text(r1)
    assert GENERIC in text(r2)
    assert r1.status_code == r2.status_code
    assert "no existe" not in text(r1)


# CP-02 Fuerza bruta: bloqueo tras 5 intentos (A07)
def test_cp02_bloqueo_tras_cinco_intentos_fallidos(client):
    for _ in range(5):
        password_step(client, "estudiante", "Incorrecta#2026")
    r = password_step(client, "estudiante")
    assert "bloqueada" in text(r)
    assert "/mfa" not in (r.location or "")


# CP-03 Estudiante intenta entrar a la administración (A01)
def test_cp03_estudiante_no_accede_a_admin(client):
    login(client, "estudiante")
    assert client.get("/admin/usuarios").status_code == 403
    assert client.get("/admin/usuarios/1/editar").status_code == 403


# CP-04 Inyección SQL en el buscador y en el login (A05)
def test_cp04_inyeccion_sql_sin_efecto(app, client):
    login(client, "estudiante")
    for payload in ["x%' OR 1=1 --", "' UNION SELECT id FROM users --"]:
        r = client.get("/documentos/", query_string={"q": payload})
        assert r.status_code == 200
        assert "Banco de preguntas" not in text(r)
        assert "Notas parciales" not in text(r)
    other = app.test_client()
    r = password_step(other, "admin' --", "x")
    assert r.status_code == 401
    assert "/mfa" not in (r.location or "")


# CP-05 Contraseña almacenada con Argon2id y sal (A04)
def test_cp05_contrasena_guardada_con_argon2id(app):
    with app.app_context():
        user = User.query.filter_by(username="docente").first()
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORDS["docente"] not in user.password_hash
        assert user.check_password(PASSWORDS["docente"])
        first = user.password_hash
        user.set_password(PASSWORDS["docente"])
        assert user.password_hash != first


# CP-06 IDOR sobre documentos ajenos (A01)
def test_cp06_estudiante_no_ve_documento_privado_ajeno(client):
    login(client, "estudiante")
    assert client.get("/documentos/3").status_code == 403
    assert client.get("/documentos/3/descargar").status_code == 403
    assert client.get("/documentos/5").status_code == 200


def test_cp06_docente_no_edita_documento_de_otro_docente(app, client):
    login(client, "docente2")
    r = post_form(
        client,
        "/documentos/3/editar",
        {"title": "Modificado por otro", "visibility": "publico"},
        token_url="/documentos/nuevo",
    )
    assert r.status_code == 403
    with app.app_context():
        assert db.session.get(Document, 3).title != "Modificado por otro"


# CP-07 Falsificación de petición (CSRF) (A01)
def test_cp07_formulario_sin_token_csrf_es_rechazado(app, client):
    login(client, "admin")
    r = client.post(
        "/admin/usuarios/nuevo",
        data={
            "username": "intruso",
            "email": "intruso@correo.com",
            "full_name": "Cuenta creada por CSRF",
            "role": "admin",
            "password": "Intruso#SecureDocs26",
        },
    )
    assert r.status_code == 400
    with app.app_context():
        assert User.query.filter_by(username="intruso").first() is None


# CP-08 Subida de archivo malicioso (A06)
def upload(client, name, content, title="Prueba de subida"):
    return post_form(
        client,
        "/documentos/nuevo",
        {
            "title": title,
            "description": "",
            "visibility": "publico",
            "archivo": (io.BytesIO(content), name),
        },
        content_type="multipart/form-data",
    )


def test_cp08_archivo_malicioso_rechazado(app, client):
    login(client, "docente")
    php = b"<?php system($_GET['c']); ?>"
    upload(client, "shell.php", php)
    upload(client, "shell.pdf", php)
    upload(client, "../../run.py", b"print('sobrescrito')")
    r = upload(client, "grande.pdf", b"%PDF-1.4\n" + b"0" * (11 * 1024 * 1024))
    assert r.status_code == 413
    with app.app_context():
        assert Document.query.filter_by(title="Prueba de subida").count() == 0


def test_cp08_archivo_valido_se_guarda_cifrado_con_nombre_aleatorio(app, client):
    login(client, "docente")
    upload(client, "apuntes.pdf", b"%PDF-1.4\n%contenido de prueba\n")
    with app.app_context():
        doc = Document.query.filter_by(title="Prueba de subida").one()
        assert doc.filename != "apuntes.pdf"
        path = os.path.join(app.config["UPLOAD_FOLDER"], doc.filename)
        with open(path, "rb") as fh:
            assert b"contenido de prueba" not in fh.read()
    r = client.get(f"/documentos/{doc.id}/descargar")
    assert r.status_code == 200
    assert b"contenido de prueba" in r.data


def test_cp08_archivos_no_quedan_en_carpeta_publica(client):
    assert client.get("/static/uploads/documento_3.txt").status_code == 404
    r = client.get("/documentos/3/descargar")
    assert r.status_code in (302, 401)


# CP-09 XSS almacenado en el título (A05)
def test_cp09_xss_almacenado_en_titulo(app):
    payload = "<script>alert('xss')</script>"
    docente = app.test_client()
    login(docente, "docente")
    upload(docente, "xss.pdf", b"%PDF-1.4\n", title=payload)

    estudiante = app.test_client()
    login(estudiante, "estudiante")
    r = estudiante.get("/documentos/")
    assert payload not in text(r)
    assert "&lt;script&gt;" in text(r)
    r = estudiante.get("/documentos/", query_string={"q": "<img src=x onerror=alert(1)>"})
    assert "<img src=x onerror" not in text(r)


# CP-10 Evasión del segundo factor (A07)
def test_cp10_no_se_puede_saltar_el_mfa(client):
    r = password_step(client, "admin")
    assert "/mfa" in r.location
    r = client.get("/panel")
    assert r.status_code == 302
    assert "/login" in r.location
    assert client.get("/admin/usuarios").status_code in (302, 401, 403)


# CP-11 Sesión invalidada al salir y por inactividad (A07)
def test_cp11_cookie_vieja_no_sirve_despues_de_salir(client):
    login(client, "docente")
    old = client.get_cookie("session").value
    client.get("/logout")
    client.set_cookie("session", old)
    r = client.get("/panel")
    assert r.status_code == 302


def test_cp11_sesion_expira_por_inactividad(client):
    login(client, "docente")
    assert client.get("/panel").status_code == 200
    with client.session_transaction() as sess:
        sess["last_seen"] = time.time() - 16 * 60
    assert client.get("/panel").status_code == 302


# CP-12 Configuración: cabeceras, secretos y errores (A02)
def test_cp12_cabeceras_y_cookies(client):
    r = client.get("/login")
    for header in (
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    ):
        assert header in r.headers
    assert "unsafe-inline" not in r.headers["Content-Security-Policy"]
    login(client, "docente")
    cookie = client.get_cookie("session")
    assert cookie.http_only
    assert cookie.same_site == "Lax"


def test_cp12_secreto_desde_el_entorno_y_sin_debug(monkeypatch, tmp_path):
    monkeypatch.setenv("SECRET_KEY", "valor-desde-el-entorno")
    monkeypatch.setenv("FILE_ENCRYPTION_KEY", "1" * 64)
    app = create_app(
        {"SQLALCHEMY_DATABASE_URI": "sqlite://", "UPLOAD_FOLDER": str(tmp_path)}
    )
    assert app.secret_key == "valor-desde-el-entorno"
    with open(os.path.join(os.path.dirname(__file__), "..", "run.py"), encoding="utf-8") as fh:
        assert "debug=True" not in fh.read()


def test_cp12_error_sin_traza(client):
    login(client, "docente")
    r = client.get("/documentos/999")
    assert r.status_code == 404
    assert "Traceback" not in text(r)


# CP-13 Bitácora de auditoría encadenada (A09)
def test_cp13_bitacora_registra_y_detecta_alteraciones(app, client):
    from app.models import AuditLog
    from app.security import verify_chain

    password_step(client, "estudiante", "Incorrecta#2026")
    login(client, "estudiante")
    client.get("/admin/usuarios")
    with app.app_context():
        actions = [e.action for e in AuditLog.query.order_by(AuditLog.id)]
        assert "login_fallido" in actions
        assert "login_ok" in actions
        assert "acceso_denegado" in actions
        assert verify_chain()[0] is True
        entry = AuditLog.query.order_by(AuditLog.id).first()
        entry.detail = "registro alterado"
        db.session.commit()
        assert verify_chain()[0] is False
