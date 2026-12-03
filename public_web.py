"""Observe response headers from one public HTTPS page."""
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit


def assess_headers(headers):
    checks = [
        ('HSTS', 'Strict-Transport-Security', 'El navegador puede recordar que debe usar HTTPS.'),
        ('Content Security Policy', 'Content-Security-Policy', 'La página puede limitar los scripts que permite cargar.'),
        ('Tipo de contenido', 'X-Content-Type-Options', 'La opción nosniff evita que el navegador adivine el tipo de archivo.'),
        ('Política de referencia', 'Referrer-Policy', 'La página puede limitar qué dirección comparte al seguir enlaces.'),
        ('Permisos del navegador', 'Permissions-Policy', 'La página puede restringir funciones como cámara y micrófono.'),
    ]
    results = []
    for name, header, detail in checks:
        value = headers.get(header, '').strip()
        status = 'Presente' if value else 'No observada'
        if value and header == 'X-Content-Type-Options' and value.lower() != 'nosniff':
            status, detail = 'Revisar', 'El servidor envió un valor distinto de nosniff.'
        if value and header == 'Strict-Transport-Security':
            age = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', value, re.I)
            if not age or not age[1].strip('0'):
                status, detail = 'Revisar', 'La política HTTPS carece de un plazo positivo reconocible.'
        results.append(dict(name=name, ref='HTTP', status=status, detail=detail))
    return results


def observe_page(value):
    if not isinstance(value, str) or not value.isascii() or len(value) > 2048 or re.search(r'[\s\x00-\x1f\x7f\\]', value):
        raise ValueError('Introduce una URL HTTPS válida.')
    url = urlsplit(value)
    host = url.hostname
    if url.scheme != 'https' or not host or url.username is not None or url.port not in (None, 443):
        raise ValueError('Usa una dirección HTTPS pública sin credenciales en el puerto estándar.')
    # Pin the numeric address while retaining the hostname for TLS and HTTP.
    addresses = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(item[4][0]).is_global or
                            ipaddress.ip_address(item[4][0]).is_multicast for item in addresses):
        raise ValueError('La dirección debe resolverse a una IPv4 pública.')
    context = ssl.create_default_context()
    connection = http.client.HTTPSConnection(host, timeout=6, context=context)
    with socket.create_connection(addresses[0][4], timeout=6) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            connection.sock = tls
            try:
                path = (url.path or '/') + ('?' + url.query if url.query else '')
                connection.request('GET', path, headers={'Connection': 'close'})
                with connection.getresponse() as response:
                    if 300 <= response.status < 400:
                        raise ValueError('La página redirige a otra dirección. Usa la URL final del navegador.')
                    if not 200 <= response.status < 300:
                        raise ValueError(f'La web respondió HTTP {response.status}. La evaluación quedó inconclusa.')
                    return {'status': response.status, 'headers': assess_headers(response.headers)}
            finally:
                connection.close()
