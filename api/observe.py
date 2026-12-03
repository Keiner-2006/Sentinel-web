"""Restricted, read-only HTTPS header demonstration for Vercel."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler
from public_web import observe_page

ALLOWED = frozenset(
    value.strip() for value in os.environ.get(
        'SENTINEL_ALLOWED_URLS', 'https://example.com/'
    ).split(',') if value.strip()
)
_cache = {}

class handler(BaseHTTPRequestHandler):
    def reply(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096:
                return self.reply({'error': 'Solicitud no válida.'}, 400)
            if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                return self.reply({'error': 'Se requiere JSON.'}, 415)
            payload = json.loads(self.rfile.read(length))
            url = payload.get('url') if isinstance(payload, dict) else None
            if not isinstance(url, str) or url not in ALLOWED:
                return self.reply({'error': 'Esta demostración solo admite URLs autorizadas. Prueba https://example.com/.'}, 403)
            cached = _cache.get(url)
            if cached and time.monotonic() - cached[0] < 120:
                return self.reply(cached[1])
            result = observe_page(url)
            _cache[url] = (time.monotonic(), result)
            return self.reply(result)
        except (ValueError, TypeError):
            return self.reply({'error': 'La evaluación no pudo completarse.'}, 400)
        except Exception:
            return self.reply({'error': 'No fue posible consultar la página autorizada.'}, 502)
