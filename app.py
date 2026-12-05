import base64
import importlib.util
import json
import tempfile
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
import os


ROOT = Path(__file__).resolve().parent
MAX_REQUEST_SIZE = 8 * 1024 * 1024
MAX_IMAGE_SIZE = 5 * 1024 * 1024
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".bmp", ".gif"}


def load_script(filename, module_name):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / filename)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cipher = load_script("encrypt-decrypt-msg.py", "message_cipher")
password_checker = load_script(
    "password-complexity-checker.py", "password_complexity_checker"
)
image_transform = None


def run_project(data):
    project = data.get("project")
    if project == "cipher":
        message = data.get("message")
        shift = data.get("shift")
        mode = data.get("mode")
        if not isinstance(message, str) or not message:
            raise ValueError("Enter a message first.")
        if isinstance(shift, bool) or not isinstance(shift, int):
            raise ValueError("Enter a whole number for the shift.")
        if mode == "encrypt":
            result = cipher.caesar_encrypt(message, shift)
        elif mode == "decrypt":
            result = cipher.caesar_decrypt(message, shift)
        else:
            raise ValueError("Choose encrypt or decrypt.")
        return {"project": project, "result": result}

    if project == "password":
        password = data.get("password")
        if not isinstance(password, str) or not password:
            raise ValueError("Enter a password to check.")
        result = password_checker.check_password_strength(password)
        return {"project": project, "result": result}

    if project == "image":
        global image_transform
        encoded_image = data.get("image")
        filename = data.get("filename")
        key = data.get("key")
        mode = data.get("mode")
        if not isinstance(encoded_image, str) or not encoded_image:
            raise ValueError("Choose an image file first.")
        if not isinstance(filename, str):
            raise ValueError("Choose a supported image file.")
        suffix = Path(filename).suffix.lower()
        if suffix not in IMAGE_SUFFIXES:
            raise ValueError("Choose a PNG, JPG, JPEG, BMP, or GIF image.")
        if isinstance(key, bool) or not isinstance(key, int):
            raise ValueError("Enter a whole number for the key.")
        if mode not in {"encrypt", "decrypt"}:
            raise ValueError("Choose encrypt or decrypt.")
        try:
            image_bytes = base64.b64decode(encoded_image, validate=True)
        except (ValueError, base64.binascii.Error) as error:
            raise ValueError("The selected image could not be read.") from error
        if not image_bytes or len(image_bytes) > MAX_IMAGE_SIZE:
            raise ValueError("The image must be smaller than 5 MB.")
        if image_transform is None:
            try:
                image_transform = load_script(
                    "encrypt-decrypt-image.py", "image_transform"
                )
            except ModuleNotFoundError as error:
                raise RuntimeError(
                    "Image transform requires Pillow and NumPy. Install them with: "
                    "python -m pip install pillow numpy"
                ) from error

        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir) / f"input{suffix}"
            output_path = Path(temp_dir) / "transformed.png"
            input_path.write_bytes(image_bytes)
            transform = (
                image_transform.encrypt_image
                if mode == "encrypt"
                else image_transform.decrypt_image
            )
            transform(str(input_path), str(output_path), key)
            output = base64.b64encode(output_path.read_bytes()).decode("ascii")
        return {"project": project, "result": output, "content_type": "image/png"}

    raise ValueError("Choose a supported project.")


class ScriptDeskHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def do_POST(self):
        if urlparse(self.path).path != "/api/run":
            self.send_error(404)
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > MAX_REQUEST_SIZE:
                raise ValueError("Request must be smaller than 8 MB.")
            payload = json.loads(self.rfile.read(content_length))
            if not isinstance(payload, dict):
                raise ValueError("Invalid request.")
            response = run_project(payload)
        except (ValueError, json.JSONDecodeError) as error:
            self._send_json({"error": str(error)}, status=400)
            return
        except Exception as error:
            self._send_json({"error": f"Script error: {error}"}, status=500)
            return

        self._send_json(response)

    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    # server = ThreadingHTTPServer(("127.0.0.1", 8000), ScriptDeskHandler)
    # print("ScriptDesk is running at http://127.0.0.1:8000") 
    server = ThreadingHTTPServer(
    ("0.0.0.0", int(os.environ.get("PORT", 8000))),
    ScriptDeskHandler
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ScriptDesk.")
    finally:
        server.server_close()