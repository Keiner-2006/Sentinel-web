from ..common import (MAX_FINDINGS, base_result, limited_text, normalize_metadata,
                      require_object, safe_relative_path, safe_timestamp, severity)


def normalize(report, metadata):
    report = require_object(report)
    results = report.get('Results')
    if not isinstance(results, list):
        raise ValueError('Formato Trivy no reconocido. Se espera Results[].')

    findings = []
    total = 0
    skipped = False
    for result in results:
        if not isinstance(result, dict):
            skipped = True
            continue
        vulnerabilities = result.get('Vulnerabilities') or []
        if not isinstance(vulnerabilities, list):
            skipped = True
            continue
        for vulnerability in vulnerabilities:
            total += 1
            if len(findings) >= MAX_FINDINGS:
                continue
            if not isinstance(vulnerability, dict):
                skipped = True
                continue
            path = safe_relative_path(result.get('Target'))
            if result.get('Target') and not path:
                skipped = True
            findings.append({
                'tool': 'trivy',
                'rule': limited_text(vulnerability.get('VulnerabilityID'), 'Identificador desconocido', 120),
                'title': limited_text(vulnerability.get('Title'), 'Vulnerabilidad de dependencia', 240),
                'severity': severity(vulnerability.get('Severity')),
                'confidence': 'Desconocida',
                'path': path,
                'line': None,
                'ecosystem': limited_text(result.get('Type'), maximum=80),
                'package': limited_text(vulnerability.get('PkgName'), 'Paquete desconocido', 200),
                'installed_version': limited_text(vulnerability.get('InstalledVersion'), 'Desconocida', 120),
                'fixed_version': limited_text(vulnerability.get('FixedVersion'), 'Desconocida', 120),
                'vulnerability_id': limited_text(vulnerability.get('VulnerabilityID'), maximum=120),
            })

    diagnostics = ['Se omitieron registros de vulnerabilidad con formato inválido.'] if skipped else []
    truncated = total > MAX_FINDINGS
    if truncated:
        diagnostics.append(f'El informe contiene más de {MAX_FINDINGS} vulnerabilidades; se importó el límite.')
    tool_metadata = normalize_metadata(metadata, report, ('Version', 'version'))
    database_updated_at = None
    report_metadata = report.get('Metadata')
    if isinstance(report_metadata, dict):
        database = report_metadata.get('Db')
        if isinstance(database, dict):
            database_updated_at = safe_timestamp(database.get('UpdatedAt'))
    return base_result('trivy', report, tool_metadata, total, findings, diagnostics, truncated,
                       {'database_updated_at': database_updated_at})
