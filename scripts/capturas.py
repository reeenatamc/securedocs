"""Genera capturas PNG de las evidencias con Edge o Chrome en modo headless.

    python scripts/capturas.py html docs/evidencias/html/h1_sqli_v1.0.html ...
    python scripts/capturas.py texto docs/evidencias/pytest_v2.0.txt ...

Las páginas HTML se guardaron con <base href> al servidor local, así que el
servidor tiene que estar levantado para que carguen los estilos.
"""
import html
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "evidencias", "capturas")
BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "chromium",
    "google-chrome",
]


def browser():
    for b in BROWSERS:
        if os.path.exists(b) or shutil.which(b):
            return b
    sys.exit("No se encontró Edge ni Chrome.")


def shot(src, dest, width=1280, height=800):
    url = "file:///" + os.path.abspath(src).replace("\\", "/")
    dest = os.path.abspath(dest)
    if os.path.exists(dest):
        os.unlink(dest)
    proc = subprocess.Popen(
        [browser(), "--headless=new", "--disable-gpu", "--no-first-run",
         "--hide-scrollbars", f"--window-size={width},{height}",
         f"--screenshot={dest}", url],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        if proc.poll() is not None or (os.path.exists(dest) and os.path.getsize(dest) > 0):
            break
        time.sleep(1)
    time.sleep(0.5)
    if proc.poll() is None:
        proc.kill()
    print(dest if os.path.exists(dest) else f"ERROR {dest}")


def text_page(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        body = html.escape(fh.read())
    lines = body.count("\n") + 1
    page = (
        "<html><body style='margin:0;background:#1e1e1e'>"
        "<pre style='font:13px Consolas,monospace;color:#d4d4d4;padding:16px;"
        "white-space:pre-wrap;margin:0'>" + body + "</pre></body></html>"
    )
    tmp = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8")
    tmp.write(page)
    tmp.close()
    return tmp.name, max(300, min(2400, 20 * lines + 40))


def main():
    os.makedirs(OUT, exist_ok=True)
    mode, files = sys.argv[1], sys.argv[2:]
    for f in files:
        name = os.path.splitext(os.path.basename(f))[0] + ".png"
        dest = os.path.join(OUT, name)
        if mode == "html":
            shot(f, dest)
        else:
            page, height = text_page(f)
            shot(page, dest, width=1100, height=height)
            os.unlink(page)


if __name__ == "__main__":
    main()
