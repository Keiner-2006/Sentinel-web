import re

from ..common import (MAX_FINDINGS, base_result, limited_text, safe_commit,
                      safe_line, safe_relative_path, require_object)

VERSION = re.compile(r'v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?')
RULE_ID = r'[A-Za-z0-9_.-]{1,120}'


def normalize(report, metadata):
    if isinstance(report, list):
        source_findings = report
        report_object = {}
    else:
        report_object = require_object(report)
        source_findings = report_object.get('Findings', [])
        if source_findings is None:
            source_findings = []
        if not isinstance(source_findings, list):
            raise ValueError('Formato Gitleaks no reconocido. Se espera un arreglo de hallazgos.')

    version = metadata.get('tool_version') if isinstance(metadata, dict) else None
    version = version if isinstance(version, str) and VERSION.fullmatch(version) else None
    revision = metadata.get('revision') if isinstance(metadata, dict) else None
    revision = safe_commit(revision)

    normalized = []
    skipped = False
    for item in source_findings[:MAX_FINDINGS]:
        if not isinstance(item, dict):
            skipped = True
            continue
        rule = limited_text(item.get('RuleID'), maximum=120, pattern=RULE_ID)
        path = safe_relative_path(item.get('File'))
        commit = safe_commit(item.get('Commit')) or revision
        line = safe_line(item.get('StartLine') or item.get('Line'))
        end_line = safe_line(item.get('EndLine'))
        if not rule or not path:
            skipped = True
            continue
        normalized.append({
            'tool': 'gitleaks',
            'rule': rule,
            'severity': 'Sin clasificar',
            'confidence': 'Desconocida',
            'path': path,
            'line': line,
            'end_line': end_line,
            'commit': commit,
        })

    diagnostics = ['Se omitieron hallazgos con regla o ruta inválida.'] if skipped else []
    truncated = len(source_findings) > MAX_FINDINGS
    if truncated:
        diagnostics.append(f'El informe contiene más de {MAX_FINDINGS} hallazgos; se importó el límite.')
    return base_result('gitleaks', report_object, {'tool_version': version, 'revision': revision},
                       len(source_findings), normalized, diagnostics, truncated)
