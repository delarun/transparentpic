#!/usr/bin/env python3
"""Раздаёт public/ по HTTPS в локальной сети (камере в браузере нужен https).

HTTPS на порту PORT (8443), а на HTTP_PORT (8090) — редирект на https.
Самоподписанный сертификат создаётся в certs/ при первом запуске.
"""
import functools
import http.server
import os
import ssl
import subprocess
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PUBLIC = ROOT / "public"
CERTS = ROOT / "certs"
PORT = int(os.environ.get("PORT", 8443))
HTTP_PORT = int(os.environ.get("HTTP_PORT", 8090))


def local_ips() -> list[str]:
    """Все IPv4 ПК; домашние 192.168.* первыми (они и нужны телефону)."""
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                         capture_output=True, text=True).stdout
    ips = [line.split()[3].split("/")[0] for line in out.splitlines()]
    return sorted(ips, key=lambda a: not a.startswith("192.168.")) or ["127.0.0.1"]


def ensure_cert(ips: list[str]) -> tuple[Path, Path]:
    crt, key = CERTS / "cert.pem", CERTS / "key.pem"
    if crt.exists() and key.exists():
        return crt, key
    CERTS.mkdir(exist_ok=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
         "-keyout", str(key), "-out", str(crt), "-subj", "/CN=TransparentPic",
         "-addext", "subjectAltName=" + ",".join([f"IP:{a}" for a in ips] + ["IP:127.0.0.1", "DNS:localhost"])],
        check=True, capture_output=True,
    )
    key.chmod(0o600)
    return crt, key


class Redirect(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = (self.headers.get("Host") or local_ips()[0]).split(":")[0]
        self.send_response(301)
        self.send_header("Location", f"https://{host}:{PORT}{self.path}")
        self.end_headers()

    do_HEAD = do_GET


def main():
    ips = local_ips()
    ip = ips[0]
    crt, key = ensure_cert(ips)

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(PUBLIC))
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    # рукопожатие в потоке обработчика, чтобы зависший клиент не блокировал accept
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)

    redirect = http.server.ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Redirect)
    threading.Thread(target=redirect.serve_forever, daemon=True).start()

    print(f"https://{ip}:{PORT}/  (http://{ip}:{HTTP_PORT}/ перенаправляет туда)", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
