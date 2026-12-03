import re
import uuid
from datetime import datetime, timezone

MAX_FINDINGS = 500
MAX_DIAGNOSTICS = 20
SEVERITIES = {'INFO': 'Informativa', 'INFORMATIONAL': 'Informativa', 'LOW': 'Baja',
              'MEDIUM': 'Media', 'MODERATE': 'Media', 'HIGH': 'Alta',
              'ERROR': 'Alta', 'WARNING': 'Media', 'CRITICAL': 'Crítica',
              'UNKNOWN': 'Sin clasificar'}


def require_object(value, description='informe'):
    if not isinstance(value, dict):
        raise ValueError(f'Formato inválido: se esperaba un {description} JSON.')
    return value


def limited_text(value, default=None, maximum=200, pattern=None):
    if not isinstance(value, (str, int)):
        return default
    result = str(value).strip()
    if not result or len(result) > maximum:
        return default
    if pattern and not re.fullmatch(pattern, result):
        return default
    return result


def safe_relative_path(value):
    if not isinstance(value, str) or not value or len(value) > 500:
        return None
    path = value.replace('\\', '/')
    if path.startswith('/') or re.match(r'^[A-Za-z]:', path) or '\x00' in path:
        return None
    parts = path.split('/')
    if any(part in ('', '.', '..') for part in parts):
        return None
    return path


def safe_line(value):
    try:
        line = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return line if 1 <= line <= 2_147_483_647 else None


def safe_commit(value):
    return limited_text(value, maximum=64, pattern=r'[0-9a-fA-F]{7,64}')

def safe_tool_version(value):
    return limited_text(value, maximum=80, pattern=r'v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?')

def safe_timestamp(value):
    if not isinstance(value, str) or len(value) > 80:
        return None
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).isoformat()
    except ValueError:
        return None


def severity(value):
    if not isinstance(value, str):
        return 'Sin clasificar'
    return SEVERITIES.get(value.strip().upper(), 'Sin clasificar')


def normalize_metadata(metadata, report, version_keys=()):
    metadata = metadata if isinstance(metadata, dict) else {}
    version = metadata.get('tool_version')
    if version is None:
        for key in version_keys:
            if report.get(key) is not None:
                version = report[key]
                break
    revision = metadata.get('revision')
    return {
        'tool_version': safe_tool_version(version),
        'revision': safe_commit(revision),
    }


def base_result(tool, report, metadata, source_count, findings, diagnostics=None, truncated=False,
                extra=None):
    diagnostics = list(diagnostics or [])[:MAX_DIAGNOSTICS]
    status = 'truncated' if truncated else (
        'partial' if diagnostics else ('empty' if not findings else 'complete')
    )
    execution_id = str(uuid.uuid4())
    for index, finding in enumerate(findings, 1):
        finding['observation_id'] = f'{execution_id}:{index}'
    result = {
        'schema_version': '1.0',
        'execution_id': execution_id,
        'tool': tool,
        'tool_version': metadata.get('tool_version'),
        'revision': metadata.get('revision'),
        'imported_at': datetime.now(timezone.utc).isoformat(),
        'status': status,
        'source_count': source_count,
        'finding_count': len(findings),
        'truncated': truncated,
        'diagnostics': diagnostics,
        'findings': findings,
    }
    if extra:
        result.update(extra)
    return result


def report_errors(value, message):
    if isinstance(value, list) and value:
        return [message]
    return []
