"""Local evidence workspace and public HTTPS response review."""
import json, os, sqlite3, time, uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
from urllib.parse import urlsplit
import http.client
import ssl
from public_web import observe_page
from adapters import normalize_report
from adapters.common import safe_commit, safe_line, safe_relative_path, limited_text
ROOT = Path(__file__).resolve().parent
PORT = 8765
MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_EVALUATIONS = 100

class StorageUnavailable(Exception):
    pass

def check(name, ref, weak, strong, explanation):
    return dict(name=name, ref=ref, weak=weak, strong=strong, explanation=explanation)

def run_lab():
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE contacts (name TEXT NOT NULL)')
        db.execute('INSERT INTO contacts VALUES (?)', ("O'Connor",))
        value = "O'Connor"  # ordinary fictional name; fixed regression fixture
        try:
            db.execute("SELECT name FROM contacts WHERE name = '" + value + "'").fetchall()
            weak = 'La consulta concatenada se ejecutó sin error.'
        except sqlite3.Error:
            weak = 'La consulta concatenada produjo un error de sintaxis.'
        strong = db.execute('SELECT name FROM contacts WHERE name = ?', (value,)).fetchall()
    # Test actual authorization decisions over synthetic data.
    vehicles = {1: {'owner': 'cliente-A'}, 2: {'owner': 'cliente-B'}}
    def unguarded(user, vehicle): return vehicles.get(vehicle)
    def guarded(user, vehicle):
        item = vehicles.get(vehicle)
        return item if item and item['owner'] == user else None
    stale = {'at': time.time() - 600, 'lat': 10.0, 'lon': -73.0}
    def fresh(item): return time.time() - item['at'] <= 120
    # Fixed malformed input demonstrates error handling without disclosing details.
    def raw_error():
        try: int('demo')
        except ValueError as e: return str(e)
    def safe_error():
        try: int('demo')
        except ValueError: return 'Entrada inválida'
    return [
        check('Consultas SQL y entradas con apóstrofo','A05:2025 / WSTG-INPV-05',weak, f'Consulta parametrizada: {len(strong)} registro válido.', 'Prueba de regresión real en SQLite en memoria. Un error de sintaxis evidencia fragilidad, no confirma por sí solo explotación SQLi.'),
        check('Aislamiento de vehículos entre clientes','A01:2025', 'Acceso a vehículo ajeno: '+str(unguarded('cliente-A',2) is not None), 'Acceso a vehículo ajeno: '+str(guarded('cliente-A',2) is not None), 'La autorización debe comprobar la pertenencia del recurso en el servidor.'),
        check('Vigencia de ubicación GPS','Confiabilidad / A06:2025', 'Ubicación de hace 10 min presentada sin advertencia.', 'Estado: '+('vigente' if fresh(stale) else 'desactualizado'), 'Umbral de laboratorio: 120 segundos; en producción depende del SLA y frecuencia de reporte.'),
        check('Manejo de errores','A10:2025', 'Detalle interno: '+raw_error(), 'Respuesta controlada: '+safe_error(), 'Separar mensajes públicos y diagnóstico interno sin exponer detalles sensibles.')]

def postgres_driver():
    if not os.environ.get('DATABASE_URL'):
        raise StorageUnavailable('PostgreSQL no está configurado. Define DATABASE_URL para activar el modo persistente.')
    try:
        import psycopg2
        import psycopg2.extras
    except ImportError as exc:
        raise StorageUnavailable('Falta el controlador PostgreSQL. Instala psycopg2-binary para activar el modo persistente.') from exc
    return psycopg2

def initialize_storage():
    pg = postgres_driver()
    connection = None
    try:
        connection = pg.connect(os.environ['DATABASE_URL'])
        with connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS sentinel_evaluations (
                        id UUID PRIMARY KEY,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        snapshot JSONB NOT NULL
                            CHECK (jsonb_typeof(snapshot) = 'object')
                    )
                """)
    except pg.Error as exc:
        raise StorageUnavailable('No se pudo inicializar la base PostgreSQL.') from exc
    finally:
        if connection is not None:
            connection.close()

def validate_snapshot(snapshot):
    if not isinstance(snapshot, dict):
        raise ValueError('Se esperaba una evaluación JSON.')
    alerts = snapshot.get('zap', [])
    if not isinstance(alerts, list) or len(alerts) > 500:
        raise ValueError('La evaluación debe contener como máximo 500 alertas ZAP.')
    imports = snapshot.get('toolImports', [])
    if not isinstance(imports, list) or len(imports) > 20:
        raise ValueError('La evaluación debe contener como máximo 20 informes de herramientas.')
    clean_imports = []
    observation_tools = {}
    zap_report = snapshot.get('zapReport')
    if isinstance(zap_report, dict) and isinstance(zap_report.get('findings'), list) \
            and len(zap_report['findings']) > 500:
        raise ValueError('La evaluación debe contener como máximo 500 alertas ZAP.')
    zap_findings = (zap_report.get('findings') if isinstance(zap_report, dict)
                    and isinstance(zap_report.get('findings'), list) else alerts)
    for finding in zap_findings:
        if isinstance(finding, dict) and isinstance(finding.get('observation_id'), str):
            if finding['observation_id'] in observation_tools:
                raise ValueError('El identificador de observación está repetido.')
            observation_tools[finding['observation_id']] = 'zap'

    def register_observations(findings, tool):
        for finding in findings:
            if not isinstance(finding, dict) or not isinstance(finding.get('observation_id'), str):
                continue
            observation_id = finding['observation_id']
            if observation_id in observation_tools:
                raise ValueError('El identificador de observación está repetido.')
            observation_tools[observation_id] = tool

    for imported in imports:
        if not isinstance(imported, dict) or imported.get('tool') not in ('gitleaks', 'semgrep', 'trivy'):
            raise ValueError('Informe de herramienta inválido.')
        if imported['tool'] == 'gitleaks':
            sanitized = sanitize_gitleaks_import(imported)
            clean_imports.append(sanitized)
            register_observations(sanitized['findings'], 'gitleaks')
        else:
            findings = imported.get('findings', [])
            if not isinstance(findings, list) or len(findings) > 500:
                raise ValueError('Cada informe debe contener como máximo 500 resultados.')
            clean_imports.append(imported)
            register_observations(findings, imported['tool'])

    links = snapshot.get('reviewLinks', [])
    if not isinstance(links, list) or len(links) > 200:
        raise ValueError('La evaluación debe contener como máximo 200 vinculaciones.')
    clean_links = []
    for link in links:
        if not isinstance(link, dict):
            raise ValueError('Vinculación de observaciones inválida.')
        link_id = limited_text(link.get('id'), maximum=80, pattern=r'[A-Za-z0-9:_-]{1,80}')
        references = link.get('observation_ids')
        if not link_id or not isinstance(references, list) or not 2 <= len(references) <= 20:
            raise ValueError('Cada vinculación debe referir entre 2 y 20 observaciones.')
        if (any(not isinstance(ref, str) for ref in references)
                or len(set(references)) != len(references)
                or any(ref not in observation_tools for ref in references)):
            raise ValueError('La vinculación contiene observaciones inexistentes o repetidas.')
        if len({observation_tools[ref] for ref in references}) < 2:
            raise ValueError('Una vinculación debe relacionar al menos dos herramientas distintas.')
        clean_links.append({'id': link_id, 'observation_ids': references})
    snapshot = dict(snapshot)
    snapshot['toolImports'] = clean_imports
    snapshot['reviewLinks'] = clean_links
    try:
        encoded = json.dumps(snapshot, ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (TypeError, ValueError) as exc:
        raise ValueError('La evaluación contiene datos JSON inválidos.') from exc
    if len(encoded) > MAX_REQUEST_BYTES:
        raise ValueError('La evaluación supera el tamaño máximo de 2 MB.')
    return snapshot

def sanitize_gitleaks_import(imported):
    version = imported.get('tool_version')
    if not isinstance(version, str) or not re.fullmatch(r'v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?', version):
        version = None
    revision = safe_commit(imported.get('revision'))
    findings = imported.get('findings', [])
    if not isinstance(findings, list) or len(findings) > 500:
        raise ValueError('Cada informe debe contener como máximo 500 resultados.')
    safe_findings = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule = limited_text(finding.get('rule'), maximum=120, pattern=r'[A-Za-z0-9_.-]{1,120}')
        path = safe_relative_path(finding.get('path'))
        if not rule or not path:
            continue
        safe_findings.append({
            'tool': 'gitleaks',
            'observation_id': limited_text(finding.get('observation_id'), maximum=80,
                                           pattern=r'[A-Za-z0-9:_-]{1,80}'),
            'rule': rule,
            'severity': 'Sin clasificar',
            'confidence': 'Desconocida',
            'path': path,
            'line': safe_line(finding.get('line')),
            'end_line': safe_line(finding.get('end_line')),
            'commit': safe_commit(finding.get('commit')) or revision,
        })
    status = imported.get('status')
    if status not in ('complete', 'partial', 'empty', 'truncated'):
        status = 'partial'
    try:
        execution_id = str(uuid.UUID(imported.get('execution_id', '')))
    except (ValueError, AttributeError, TypeError):
        execution_id = str(uuid.uuid4())
    try:
        imported_at = datetime.fromisoformat(imported.get('imported_at', '')).isoformat()
    except (ValueError, TypeError):
        imported_at = None
    return {
        'schema_version': '1.0',
        'execution_id': execution_id,
        'tool': 'gitleaks',
        'tool_version': version,
        'revision': revision,
        'imported_at': imported_at,
        'status': status,
        'source_count': safe_line(imported.get('source_count')) or 0,
        'finding_count': len(safe_findings),
        'truncated': imported.get('truncated') is True,
        'diagnostics': [],
        'findings': safe_findings,
    }

def import_tool_report(tool, report, metadata=None):
    if not isinstance(report, dict) and not (tool == 'gitleaks' and isinstance(report, list)):
        raise ValueError('El informe debe ser un objeto JSON.')
    return normalize_report(tool, report, metadata)

def create_evaluation(snapshot):
    pg = postgres_driver()
    evaluation_id = uuid.uuid4()
    connection = None
    try:
        connection = pg.connect(os.environ['DATABASE_URL'])
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    'INSERT INTO sentinel_evaluations (id, snapshot) VALUES (%s, %s) RETURNING created_at, updated_at',
                    (str(evaluation_id), pg.extras.Json(snapshot))
                )
                created_at, updated_at = cursor.fetchone()
        return {'id': str(evaluation_id), 'created_at': created_at.isoformat(), 'updated_at': updated_at.isoformat()}
    except pg.Error as exc:
        raise StorageUnavailable('No se pudo guardar la evaluación en PostgreSQL.') from exc
    finally:
        if connection is not None:
            connection.close()

def update_evaluation(evaluation_id, snapshot):
    pg = postgres_driver()
    connection = None
    try:
        connection = pg.connect(os.environ['DATABASE_URL'])
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    'UPDATE sentinel_evaluations SET snapshot = %s, updated_at = now() WHERE id = %s RETURNING created_at, updated_at',
                    (pg.extras.Json(snapshot), str(evaluation_id))
                )
                row = cursor.fetchone()
        if row is None:
            return None
        return {'id': str(evaluation_id), 'created_at': row[0].isoformat(), 'updated_at': row[1].isoformat()}
    except pg.Error as exc:
        raise StorageUnavailable('No se pudo actualizar la evaluación en PostgreSQL.') from exc
    finally:
        if connection is not None:
            connection.close()

def list_evaluations():
    pg = postgres_driver()
    connection = None
    try:
        connection = pg.connect(os.environ['DATABASE_URL'])
        with connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT id::text, created_at, updated_at,
                           COALESCE(snapshot->>'target', '') AS target,
                           jsonb_array_length(COALESCE(snapshot->'zap', '[]'::jsonb))
                           + COALESCE((
                               SELECT sum(jsonb_array_length(COALESCE(imported->'findings', '[]'::jsonb)))
                               FROM jsonb_array_elements(COALESCE(snapshot->'toolImports', '[]'::jsonb)) AS imported
                           ), 0) AS finding_count
                    FROM sentinel_evaluations
                    ORDER BY updated_at DESC
                    LIMIT %s
                """, (MAX_EVALUATIONS,))
                rows = cursor.fetchall()
        return [{
            'id': row[0],
            'created_at': row[1].isoformat(),
            'updated_at': row[2].isoformat(),
            'target': row[3],
            'finding_count': row[4]
        } for row in rows]
    except pg.Error as exc:
        raise StorageUnavailable('No se pudieron consultar las evaluaciones guardadas.') from exc
    finally:
        if connection is not None:
            connection.close()

def get_evaluation(evaluation_id):
    pg = postgres_driver()
    connection = None
    try:
        connection = pg.connect(os.environ['DATABASE_URL'])
        with connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    'SELECT id::text, created_at, updated_at, snapshot FROM sentinel_evaluations WHERE id = %s',
                    (str(evaluation_id),)
                )
                row = cursor.fetchone()
        if row is None:
            return None
        return {
            'id': row[0],
            'created_at': row[1].isoformat(),
            'updated_at': row[2].isoformat(),
            'snapshot': row[3]
        }
    except pg.Error as exc:
        raise StorageUnavailable('No se pudo recuperar la evaluación desde PostgreSQL.') from exc
    finally:
        if connection is not None:
            connection.close()

class Handler(BaseHTTPRequestHandler):
    def allowed(self):
        return self.headers.get('Host') in (f'127.0.0.1:{PORT}', f'localhost:{PORT}') and self.headers.get('Origin') in (None, f'http://127.0.0.1:{PORT}', f'http://localhost:{PORT}')
    def send_data(self, data, status=200, content_type='application/json; charset=utf-8'):
        if not isinstance(data, bytes): data=json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if not self.allowed(): return self.send_data({'error':'Origen no permitido'},403)
        path = urlsplit(self.path).path
        if path in ('/', '/index.html'):
            return self.send_data((ROOT/'index.html').read_bytes(),content_type='text/html; charset=utf-8')
        if path == '/laboratorio.html':
            return self.send_data((ROOT/'laboratorio.html').read_bytes(),content_type='text/html; charset=utf-8')
        if path == '/persistence.js':
            return self.send_data((ROOT/'persistence.js').read_bytes(),content_type='text/javascript; charset=utf-8')
        if path == '/adapters.js':
            return self.send_data((ROOT/'adapters.js').read_bytes(),content_type='text/javascript; charset=utf-8')
        if path == '/storage/status':
            return self.send_data({'configured': bool(os.environ.get('DATABASE_URL'))})
        if path == '/evaluations':
            try:
                return self.send_data({'evaluations': list_evaluations()})
            except StorageUnavailable as exc:
                return self.send_data({'error':str(exc)},503)
        if path.startswith('/evaluations/'):
            try:
                evaluation_id = uuid.UUID(path.removeprefix('/evaluations/'))
            except ValueError:
                return self.send_data({'error':'Identificador de evaluación inválido'},400)
            try:
                evaluation = get_evaluation(evaluation_id)
            except StorageUnavailable as exc:
                return self.send_data({'error':str(exc)},503)
            if evaluation is None:
                return self.send_data({'error':'Evaluación no encontrada'},404)
            return self.send_data(evaluation)
        return self.send_data({'error':'Ruta no disponible'},404)

    def read_json(self, max_bytes=MAX_REQUEST_BYTES):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('Content-Length inválido.')
        if length <= 0 or length > max_bytes:
            raise ValueError(f'El cuerpo debe tener entre 1 byte y {max_bytes // (1024 * 1024)} MB.')
        if self.headers.get('Content-Type', '').split(';', 1)[0].strip().lower() != 'application/json':
            raise ValueError('Se requiere Content-Type: application/json.')
        try:
            return json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError('El cuerpo no contiene JSON válido.') from exc

    def do_POST(self):
        if not self.allowed(): return self.send_data({'error':'Origen no permitido'},403)
        path = urlsplit(self.path).path
        if path == '/web/observe':
            try:
                body = self.read_json(4096)
                result = observe_page(body.get('url') if isinstance(body, dict) else None)
            except ValueError as exc:
                return self.send_data({'error': str(exc)}, 400)
            except ssl.SSLCertVerificationError:
                return self.send_data({'error': 'No se pudo validar el certificado HTTPS.'}, 502)
            except (OSError, http.client.HTTPException):
                return self.send_data({'error': 'No se recibió una respuesta HTTPS válida. Comprueba el dominio y la conexión.'}, 502)
            return self.send_data(result)
        if path == '/lab/run':
            if self.headers.get('Content-Length','0') != '0': return self.send_data({'error':'Solo se permite el laboratorio fijo, sin parámetros'},400)
            return self.send_data({'results':run_lab()})
        if path.startswith('/imports/'):
            tool = path.removeprefix('/imports/')
            try:
                report = self.read_json(MAX_IMPORT_BYTES)
                normalized = import_tool_report(tool, report, {
                    'tool_version': self.headers.get('X-Tool-Version'),
                    'revision': self.headers.get('X-Revision'),
                })
            except ValueError as exc:
                return self.send_data({'error':str(exc)},400)
            return self.send_data(normalized)
        if path != '/evaluations':
            return self.send_data({'error':'Ruta no disponible'},404)
        try:
            body = self.read_json()
            snapshot = validate_snapshot(body.get('snapshot') if isinstance(body, dict) else None)
            result = create_evaluation(snapshot)
        except ValueError as exc:
            return self.send_data({'error':str(exc)},400)
        except StorageUnavailable as exc:
            return self.send_data({'error':str(exc)},503)
        return self.send_data(result,201)

    def do_PUT(self):
        if not self.allowed(): return self.send_data({'error':'Origen no permitido'},403)
        path = urlsplit(self.path).path
        if not path.startswith('/evaluations/'):
            return self.send_data({'error':'Ruta no disponible'},404)
        try:
            evaluation_id = uuid.UUID(path.removeprefix('/evaluations/'))
            body = self.read_json()
            snapshot = validate_snapshot(body.get('snapshot') if isinstance(body, dict) else None)
            result = update_evaluation(evaluation_id, snapshot)
        except ValueError as exc:
            return self.send_data({'error':str(exc)},400)
        except StorageUnavailable as exc:
            return self.send_data({'error':str(exc)},503)
        if result is None:
            return self.send_data({'error':'Evaluación no encontrada'},404)
        return self.send_data(result)

if __name__ == '__main__':
    if os.environ.get('DATABASE_URL'):
        initialize_storage()
    print(f'Sentinel Web: http://127.0.0.1:{PORT} (solo local)')
    ThreadingHTTPServer(('127.0.0.1',PORT),Handler).serve_forever()
