# Revisión de seguridad del ciclo 1 (v1.0)

Revisión hecha sobre el tag `v1.0` con dos herramientas de análisis estático (Bandit 1.9.4 y Semgrep 1.188.0 con las reglas `p/python` y `p/flask`) y una revisión manual con la lista OWASP Top 10:2025. Cada hallazgo se explotó en local con `scripts/explotar.py` (resultado en `evidencias/explotacion_v1.0.txt`) y tiene una prueba automática en `tests/test_seguridad.py` que falla en v1.0.

Las herramientas encontraron 4 de los 12 hallazgos. Los de control de acceso, sesión, segundo factor, CSRF, subida de archivos y bitácora solo aparecieron en la revisión manual, porque dependen de la lógica de la aplicación y no de una llamada peligrosa concreta. Bandit tampoco marcó `app.run(debug=True)` en `run.py`, aunque tiene la regla B201.

| Id | Hallazgo | OWASP 2025 | Dónde | Detección | Prueba |
|----|----------|------------|-------|-----------|--------|
| H1 | Inyección SQL en el buscador de documentos | A05 Injection | `app/documents.py`, `list_documents` | Bandit B608, Semgrep tainted-sql-string | CP-04 |
| H2 | IDOR al ver, editar y borrar documentos | A01 Broken Access Control | `app/documents.py`, `view_document`, `edit_document`, `delete_document` | Manual | CP-06 |
| H3 | Rutas de administración sin verificar el rol | A01 Broken Access Control | `app/admin.py` | Manual | CP-03 |
| H4 | Contraseñas con MD5 sin sal | A04 Cryptographic Failures | `app/models.py`, `set_password` | Bandit B324, Semgrep md5-used-as-password | CP-05 |
| H5 | El login revela si el usuario existe y no limita intentos | A07 Authentication Failures | `app/auth.py`, `login` | Manual | CP-01, CP-02 |
| H6 | El segundo factor se puede saltar | A07 Authentication Failures | `app/auth.py`, `login` y `mfa` | Manual | CP-10 |
| H7 | La sesión sigue válida después de salir y no expira | A07 Authentication Failures | `app/auth.py`, `logout`; `app/models.py`, `load_user` | Manual | CP-11 |
| H8 | Formularios sin token CSRF | A01 Broken Access Control | Todos los formularios POST | Manual | CP-07 |
| H9 | XSS almacenado en el título | A05 Injection | `app/documents.py`, `highlight`; `docs/list.html` | Bandit B704 | CP-09 |
| H10 | Subida sin validación, sin límite y en carpeta pública | A06 Insecure Design | `app/documents.py`, `save_file`, `new_document` | Manual | CP-08 |
| H11 | Modo debug, clave secreta en el código y sin cabeceras | A02 Security Misconfiguration | `run.py`, `app/__init__.py` | Bandit B106 (clave), manual | CP-12 |
| H12 | No hay bitácora de auditoría | A09 Security Logging and Alerting Failures | Toda la aplicación | Manual | CP-13 |

## Lista de verificación usada en la revisión manual

| Categoría OWASP 2025 | Pregunta | Resultado v1.0 |
|----------------------|----------|----------------|
| A01 | ¿Cada ruta comprueba rol y propietario en el servidor? | No (H2, H3) |
| A01 | ¿Los formularios que cambian estado llevan token CSRF? | No (H8) |
| A02 | ¿Debug apagado, secretos fuera del código, cabeceras de seguridad? | No (H11) |
| A03 | ¿Dependencias con versión fijada y revisadas? | Versiones fijadas, sin auditar (ciclo 2) |
| A04 | ¿Contraseñas con un algoritmo lento y con sal? | No (H4) |
| A05 | ¿Consultas parametrizadas y salida escapada? | No (H1, H9) |
| A06 | ¿Los archivos subidos se validan y se guardan fuera de la carpeta pública? | No (H10) |
| A07 | ¿Mensaje genérico, bloqueo de intentos, MFA obligatorio, sesión que se invalida? | No (H5, H6, H7) |
| A08 | ¿Se verifica la integridad de lo que se guarda? | Sin control (se cubre con la bitácora encadenada) |
| A09 | ¿Se registran inicios de sesión, cambios de rol y accesos denegados? | No (H12) |
| A10 | ¿Los errores se manejan sin mostrar trazas? | No (incluido en H11) |
