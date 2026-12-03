import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # El modo debug muestra trazas y abre una consola remota; solo se enciende a mano en desarrollo.
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
