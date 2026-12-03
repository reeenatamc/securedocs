"""Validación, cifrado y almacenamiento de los archivos subidos.

Los archivos se guardan fuera de la carpeta pública, con un nombre UUID sin
extensión y cifrados con AES-256-GCM. El nombre se usa como dato asociado, así
que mover el contenido cifrado a otro nombre hace fallar el descifrado.
"""
import os
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

MAX_SIZE_MB = 10

# extensión -> (tipo MIME con el que se entrega, firmas válidas del inicio del archivo)
ALLOWED = {
    "pdf": ("application/pdf", (b"%PDF-",)),
    "png": ("image/png", (b"\x89PNG\r\n\x1a\n",)),
    "jpg": ("image/jpeg", (b"\xff\xd8\xff",)),
    "jpeg": ("image/jpeg", (b"\xff\xd8\xff",)),
    "docx": (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        (b"PK\x03\x04",),
    ),
    "txt": ("text/plain", None),
}


class UploadError(ValueError):
    pass


def extension(filename):
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def validate_upload(filename, data):
    ext = extension(filename)
    if ext not in ALLOWED:
        raise UploadError("Tipo de archivo no permitido. Se aceptan PDF, DOCX, TXT, PNG y JPG.")
    if not data:
        raise UploadError("El archivo está vacío.")
    signatures = ALLOWED[ext][1]
    if signatures is None:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadError("El archivo de texto debe estar en UTF-8.") from exc
    elif not data.startswith(signatures):
        raise UploadError("El contenido no corresponde a la extensión del archivo.")
    return ext


def mimetype(filename):
    return ALLOWED.get(extension(filename), ("application/octet-stream",))[0]


def _aes():
    return AESGCM(bytes.fromhex(current_app.config["FILE_ENCRYPTION_KEY"]))


def _path(name):
    return os.path.join(current_app.config["UPLOAD_FOLDER"], name)


def save_file(data):
    name = uuid.uuid4().hex
    nonce = os.urandom(12)
    with open(_path(name), "wb") as fh:
        fh.write(nonce + _aes().encrypt(nonce, data, name.encode()))
    return name


def load_file(name):
    with open(_path(name), "rb") as fh:
        blob = fh.read()
    return _aes().decrypt(blob[:12], blob[12:], name.encode())


def delete_file(name):
    if os.path.exists(_path(name)):
        os.remove(_path(name))
