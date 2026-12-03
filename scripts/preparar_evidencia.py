"""Prepare importable CI artifacts without source excerpts or secret matches."""
import json
import sys
from pathlib import Path


def fields(record, names):
    return {key: record[key] for key in names.split() if key in record}


def prepare(tool, report):
    if tool == 'gitleaks':
        return [fields(item, 'RuleID File Commit StartLine EndLine') for item in report]
    if tool == 'semgrep':
        results = []
        for item in report['results']:
            entry = fields(item, 'check_id path start end')
            extra = item.get('extra', {})
            entry['extra'] = {
                **fields(extra, 'severity'),
                'metadata': fields(extra.get('metadata', {}), 'confidence'),
            }
            results.append(entry)
        return {'version': report.get('version'), 'results': results,
                'errors': [{} for _ in report.get('errors', [])]}
    if tool == 'trivy':
        results = []
        for item in report.get('Results', []):
            results.append({
                **fields(item, 'Target Type'),
                'Vulnerabilities': [
                    fields(v, 'VulnerabilityID Severity PkgName InstalledVersion FixedVersion')
                    for v in item.get('Vulnerabilities', [])
                ],
            })
        return {'Results': results}
    raise ValueError('Herramienta desconocida')


if __name__ == '__main__':
    tool, source, destination = sys.argv[1:]
    report = json.loads(Path(source).read_text())
    Path(destination).write_text(json.dumps(prepare(tool, report)))
