from ..common import (MAX_FINDINGS, base_result, limited_text, normalize_metadata,
                      report_errors, require_object, safe_line, safe_relative_path,
                      severity)


def normalize(report, metadata):
    report = require_object(report)
    results = report.get('results')
    if not isinstance(results, list):
        raise ValueError('Formato Semgrep no reconocido. Se espera results[].')

    findings = []
    skipped = False
    total = len(results)
    for item in results[:MAX_FINDINGS]:
        if not isinstance(item, dict):
            skipped = True
            continue
        extra = item.get('extra') if isinstance(item.get('extra'), dict) else {}
        start = item.get('start') if isinstance(item.get('start'), dict) else {}
        end = item.get('end') if isinstance(item.get('end'), dict) else {}
        path = safe_relative_path(item.get('path'))
        rule_metadata = extra.get('metadata') if isinstance(extra.get('metadata'), dict) else {}
        confidence_value = rule_metadata.get('confidence')
        confidence = {
            'HIGH': 'Alta',
            'MEDIUM': 'Media',
            'LOW': 'Baja',
        }.get(confidence_value.upper() if isinstance(confidence_value, str) else '', 'Desconocida')
        if not path:
            skipped = True
        findings.append({
            'tool': 'semgrep',
            'rule': limited_text(item.get('check_id'), 'Regla sin identificador', 200),
            'title': limited_text(item.get('check_id'), 'Hallazgo Semgrep', 200),
            'severity': severity(extra.get('severity')),
            'confidence': confidence,
            'path': path,
            'line': safe_line(start.get('line')),
            'end_line': safe_line(end.get('line')),
            'cwe': None,
        })

    errors = report.get('errors')
    diagnostics = report_errors(errors, 'Semgrep informó errores de análisis; la cobertura puede ser parcial.')
    if skipped:
        diagnostics.append('Se omitieron campos de ubicación inválidos.')
    truncated = total > MAX_FINDINGS
    if truncated:
        diagnostics.append(f'El informe contiene más de {MAX_FINDINGS} resultados; se importó el límite.')
    tool_metadata = normalize_metadata(metadata, report, ('version', 'semgrep_version'))
    scanned = report.get('paths', {}).get('scanned') if isinstance(report.get('paths'), dict) else None
    if isinstance(scanned, list):
        scanned = len(scanned)
    source_count = len(results)
    return base_result('semgrep', report, tool_metadata, source_count, findings, diagnostics, truncated,
                       {'scanned_paths': scanned if isinstance(scanned, int) and scanned >= 0 else None,
                        'error_count': len(errors) if isinstance(errors, list) else 0})
