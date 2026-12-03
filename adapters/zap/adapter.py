from ..common import MAX_FINDINGS, base_result, limited_text, normalize_metadata, require_object

RISK = {'0': 'Informativa', '1': 'Baja', '2': 'Media', '3': 'Alta'}
CONFIDENCE = {'0': 'Falso positivo', '1': 'Baja', '2': 'Media', '3': 'Alta', '4': 'Confirmada'}


def normalize(report, metadata):
    report = require_object(report)
    sites = report.get('site')
    if isinstance(sites, dict):
        sites = [sites]
    if not isinstance(sites, list):
        raise ValueError('Formato ZAP no reconocido. Se espera site[].alerts.')

    findings = []
    total = 0
    skipped = False
    for site in sites:
        if not isinstance(site, dict) or not isinstance(site.get('alerts'), list):
            raise ValueError('Formato ZAP no reconocido. Se espera site[].alerts.')
        for alert in site['alerts']:
            if not isinstance(alert, dict):
                skipped = True
                continue
            total += 1
            if len(findings) >= MAX_FINDINGS:
                continue
            try:
                risk = RISK.get(str(int(alert.get('riskcode', -1))), 'Sin clasificar')
            except (TypeError, ValueError, OverflowError):
                risk = 'Sin clasificar'
            try:
                confidence = CONFIDENCE.get(str(int(alert.get('confidence', -1))), 'Sin clasificar')
            except (TypeError, ValueError, OverflowError):
                confidence = 'Sin clasificar'
            cwe = limited_text(alert.get('cweid'), maximum=10, pattern=r'\d+')
            plugin = limited_text(alert.get('pluginid'), maximum=20, pattern=r'\d+')
            findings.append({
                'tool': 'zap',
                'rule': plugin,
                'title': limited_text(alert.get('name') or alert.get('alert'), 'Alerta sin nombre', 180),
                'severity': risk,
                'confidence': confidence,
                'path': None,
                'line': None,
                'cwe': cwe,
                'plugin_id': plugin,
            })

    diagnostics = ['Se omitieron elementos de alerta con formato inválido.'] if skipped else []
    truncated = total > MAX_FINDINGS
    if truncated:
        diagnostics.append(f'El informe contiene más de {MAX_FINDINGS} alertas; se importó el límite.')
    tool_metadata = normalize_metadata(metadata, report, ('version', 'zapVersion'))
    return base_result('zap', report, tool_metadata, len(sites), findings, diagnostics, truncated,
                       {'source_sites': len(sites), 'source_count': total})
