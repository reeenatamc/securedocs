# SecureDocs

Gestión documental para una facultad con control de acceso por roles (Administrador, Docente y Estudiante), segundo factor TOTP y revisión de seguridad con OWASP Top 10:2025.

Proyecto de la asignatura Seguridad de la Información, Computación, UTPL, periodo octubre 2026 a febrero 2027. Docente Ing. Danilo Jaramillo Hurtado. Equipo Renata Alejandra Maldonado Bravo, Josué Sebastián Quinche Sánchez y Santiago Sarango.

## Qué hace

| Acción | Administrador | Docente | Estudiante |
|--------|---------------|---------|------------|
| Gestionar usuarios y roles | Sí | No | No |
| Ver la bitácora de auditoría | Sí | No | No |
| Subir documentos | Sí | Sí | No |
| Editar o borrar documentos | Todos | Solo los suyos | No |
| Ver documentos | Todos | Los suyos y los públicos | Públicos y los asignados |
| Cambiar su contraseña | Sí | Sí | Sí |

Stack Python 3.11, Flask 3.1, SQLAlchemy sobre SQLite (en producción se cambiaría la URL a PostgreSQL), Flask-Login, Flask-WTF para CSRF, argon2-cffi, pyotp y segno para el TOTP, cryptography para cifrar los archivos y Bootstrap 5 servido desde la propia aplicación.

## Levantar en local

```bash
python -m venv .venv
.venv/Scripts/activate            # Linux o macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"   # una vez para SECRET_KEY y otra para FILE_ENCRYPTION_KEY
flask --app run init-db
python run.py
```

La aplicación queda en http://127.0.0.1:5000. `init-db` borra y vuelve a crear la base con los usuarios y documentos de demostración. Sin `SECRET_KEY` o sin una `FILE_ENCRYPTION_KEY` de 64 caracteres hexadecimales la aplicación no arranca.

## Usuarios de demostración

| Usuario | Contraseña | Rol |
|---------|------------|-----|
| admin | Admin#SecureDocs26 | Administrador |
| docente | Docente#SecureDocs26 | Docente (Diana Torres) |
| docente2 | Docente2#SecureDocs26 | Docente (Marco Vega) |
| estudiante | Estudiante#SecureDocs26 | Estudiante (Luis Castro) |

En el primer inicio de sesión cada usuario ve un código QR para registrar SecureDocs en Google Authenticator, Microsoft Authenticator o cualquier aplicación TOTP. Para la demo, este comando imprime el secreto, el código vigente y el QR en la terminal:

```bash
flask --app run totp admin
```

Cinco intentos fallidos seguidos bloquean la cuenta un minuto, y cada fallo posterior duplica la espera. Para desbloquear durante una demo basta con volver a correr `flask --app run init-db`.

## Pruebas y análisis

```bash
pytest -v                          # 19 pruebas de seguridad, CP-01 a CP-13
bandit -r app run.py               # análisis estático
pip-audit -r requirements.txt      # dependencias con vulnerabilidades conocidas
python scripts/explotar.py --etiqueta local   # ataques contra el servidor en localhost
```

Semgrep no está en `requirements.txt` porque pesa bastante; se instala aparte con `pip install semgrep` y se corre con `semgrep scan --config p/python --config p/flask app run.py`.

## Ciclos de revisión y corrección

El tag `v1.0` es la primera versión funcional, escrita sin pensar en la seguridad. Sobre ella se corrieron Bandit, Semgrep y una revisión manual con la lista OWASP (`docs/revision_ciclo1.md`), que dieron doce hallazgos. Cada uno tiene su issue, su ataque en `scripts/explotar.py` y su prueba en `tests/test_seguridad.py`, y se corrigió en un commit propio que cierra el issue. El tag `v2.0` es el resultado.

Los reportes, las salidas de pytest de las dos versiones y las capturas están en `docs/evidencias/`.

## Estructura

```
app/
  __init__.py      fábrica de la aplicación y configuración
  models.py        usuarios, documentos, intentos de login y bitácora
  auth.py          login, segundo factor, cierre de sesión y cambio de contraseña
  documents.py     listado, búsqueda, subida, descarga y permisos por documento
  admin.py         usuarios, roles y bitácora
  security.py      roles, bloqueo, política de contraseñas, bitácora, cabeceras y errores
  storage.py       validación y cifrado AES-GCM de archivos
  cli.py           init-db y totp
tests/             pruebas de seguridad con pytest
scripts/           explotación local y capturas
docs/              revisión y evidencias
```

Todas las pruebas y los ataques de este repositorio se ejecutan solo contra localhost.
