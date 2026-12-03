# SecureDocs

Gestión documental para una facultad con control de acceso por roles (Administrador, Docente, Estudiante).
Proyecto de Seguridad de la Información, UTPL, Computación, periodo octubre 2026 a febrero 2027.

## Levantar en local

```bash
python -m venv .venv
.venv/Scripts/activate      # en Linux o macOS: source .venv/bin/activate
pip install -r requirements.txt
flask --app run init-db
python run.py
```

La aplicación queda en http://127.0.0.1:5000.
