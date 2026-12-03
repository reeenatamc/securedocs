"""Recorre la aplicación v2.0 en localhost y guarda las páginas para las capturas del informe.

    flask --app run init-db
    python run.py            # en otra terminal
    python scripts/recorrido_capturas.py
    python scripts/capturas.py html docs/evidencias/html/v2_*.html
"""
import os
import re
import sys

import pyotp
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from explotar import PASSWORDS, ROOT, save_html, secret, token  # noqa: E402

BASE = "http://127.0.0.1:5000"


def page(session, path, name, **kw):
    r = session.get(BASE + path, **kw)
    save_html(BASE, "v2_" + name, "", r.text)
    return r


def login(username, name=None):
    s = requests.Session()
    r = s.post(BASE + "/login", allow_redirects=False,
               data={"username": username, "password": PASSWORDS[username], **token(s, BASE + "/login")})
    target = r.headers["Location"]
    r = s.get(BASE + target)
    if name:
        save_html(BASE, "v2_" + name, "", r.text)
    code = pyotp.TOTP(secret(username)).now()
    s.post(BASE + target, data={"code": code, **token(s, BASE + target)})
    return s


def main():
    anon = requests.Session()
    page(anon, "/login", "01_login")
    r = anon.post(BASE + "/login", data={"username": "noexiste", "password": "x", **token(anon, BASE + "/login")})
    save_html(BASE, "v2_02_login_generico", "", r.text)

    admin = login("admin", "03_mfa_configurar")
    page(admin, "/panel", "04_panel_admin")
    page(admin, "/admin/usuarios", "05_admin_usuarios")

    est = login("estudiante")
    page(est, "/documentos/", "06_documentos_estudiante")
    page(est, "/admin/usuarios", "07_403_estudiante_admin")
    page(est, "/documentos/3", "08_403_idor")
    page(est, "/documentos/", "09_sqli_buscador", params={"q": "x%' OR 1=1 --"})

    doc = login("docente")
    r = doc.post(BASE + "/documentos/nuevo",
                 data={"title": "Formato de tesis", "visibility": "privado", **token(doc, BASE + "/documentos/nuevo")},
                 files={"archivo": ("shell.pdf", b"<?php system($_GET['c']); ?>", "application/pdf")})
    save_html(BASE, "v2_10_subida_rechazada", "", r.text)
    r = doc.post(BASE + "/documentos/nuevo",
                 data={"title": "<script>alert('xss')</script>Horario", "visibility": "publico",
                       **token(doc, BASE + "/documentos/nuevo")},
                 files={"archivo": ("horario.pdf", b"%PDF-1.4\n%horario\n", "application/pdf")})
    page(est, "/documentos/", "11_xss_escapado")

    bf = requests.Session()
    for _ in range(5):
        bf.post(BASE + "/login", data={"username": "docente2", "password": "Incorrecta#2026",
                                       **token(bf, BASE + "/login")})
    r = bf.post(BASE + "/login", data={"username": "docente2", "password": PASSWORDS["docente2"],
                                       **token(bf, BASE + "/login")})
    save_html(BASE, "v2_12_bloqueo", "", r.text)

    byp = requests.Session()
    byp.post(BASE + "/login", allow_redirects=False,
             data={"username": "admin", "password": PASSWORDS["admin"], **token(byp, BASE + "/login")})
    page(byp, "/panel", "13_mfa_evasion")

    r = admin.post(BASE + "/admin/usuarios/nuevo", headers={"Origin": "http://sitio-atacante.test"},
                   data={"username": "intruso", "email": "intruso@correo.com", "full_name": "CSRF",
                         "role": "admin", "password": "Intruso#SecureDocs26"})
    save_html(BASE, "v2_14_csrf", "", r.text)

    page(admin, "/admin/bitacora", "15_bitacora")
    print("Páginas guardadas en", os.path.join(ROOT, "docs", "evidencias", "html"))


if __name__ == "__main__":
    main()
