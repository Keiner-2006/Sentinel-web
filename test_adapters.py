import json
import unittest
from pathlib import Path

from adapters import normalize_report


FIXTURES = Path(__file__).parent / 'examples' / 'scanner-reports'


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding='utf-8'))


class ZapAdapterTests(unittest.TestCase):
    def test_imports_multiple_sites_and_strips_sensitive_fields(self):
        result = normalize_report('zap', load('zap.json'))
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['source_sites'], 2)
        self.assertEqual(result['finding_count'], 2)
        self.assertEqual(result['findings'][0]['plugin_id'], '10038')
        self.assertEqual(result['findings'][0]['severity'], 'Media')
        serialized = json.dumps(result)
        self.assertNotIn('private-path', serialized)
        self.assertNotIn('synthetic', serialized)

    def test_empty_and_malformed_reports(self):
        result = normalize_report('zap', {'site': [{'alerts': []}]})
        self.assertEqual(result['status'], 'empty')
        with self.assertRaisesRegex(ValueError, 'Formato ZAP'):
            normalize_report('zap', {'alerts': []})

    def test_truncation_is_reported_at_five_hundred(self):
        report = {'site': [{'alerts': [{'name': f'alert-{i}', 'riskcode': '1'} for i in range(501)]}]}
        result = normalize_report('zap', report)
        self.assertEqual(result['finding_count'], 500)
        self.assertTrue(result['truncated'])
        self.assertEqual(result['status'], 'truncated')


class SemgrepAdapterTests(unittest.TestCase):
    def test_maps_rule_location_and_severity_without_source_excerpt(self):
        result = normalize_report('semgrep', load('semgrep.json'), {'revision': '0123456789abcdef'})
        finding = result['findings'][0]
        self.assertEqual(finding['rule'], 'python.lang.security.audit.subprocess-shell-true')
        self.assertEqual(finding['path'], 'src/example.py')
        self.assertEqual(finding['line'], 12)
        self.assertEqual(finding['severity'], 'Media')
        self.assertEqual(result['revision'], '0123456789abcdef')
        self.assertNotIn('synthetic source excerpt', json.dumps(result))

    def test_analysis_errors_are_partial_and_empty_results_are_valid(self):
        partial = normalize_report('semgrep', {'results': [], 'errors': [{'message': 'not persisted'}]})
        self.assertEqual(partial['status'], 'partial')
        self.assertEqual(partial['error_count'], 1)
        self.assertNotIn('not persisted', json.dumps(partial))
        empty = normalize_report('semgrep', {'results': [], 'errors': []})
        self.assertEqual(empty['status'], 'empty')
        with self.assertRaisesRegex(ValueError, 'Formato Semgrep'):
            normalize_report('semgrep', {})


class TrivyAdapterTests(unittest.TestCase):
    def test_preserves_repeated_cve_occurrences_and_missing_fix(self):
        result = normalize_report('trivy', load('trivy.json'))
        findings = result['findings']
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]['vulnerability_id'], findings[1]['vulnerability_id'])
        self.assertNotEqual(findings[0]['package'], findings[1]['package'])
        self.assertEqual(findings[1]['fixed_version'], 'Desconocida')
        self.assertEqual(result['database_updated_at'], '2026-12-01T00:00:00+00:00')

    def test_empty_and_malformed_reports(self):
        self.assertEqual(normalize_report('trivy', {'Results': []})['status'], 'empty')
        with self.assertRaisesRegex(ValueError, 'Formato Trivy'):
            normalize_report('trivy', {})


class GitleaksAdapterTests(unittest.TestCase):
    def test_only_allowlisted_redacted_fields_survive(self):
        marker = 'SYNTHETIC_GITLEAKS_SECRET_VALUE_9f7d21'
        report = [{
            'RuleID': 'generic-api-key',
            'File': 'src/example.py',
            'Commit': '0123456789abcdef0123456789abcdef01234567',
            'StartLine': 7,
            'Secret': marker,
            'Match': marker,
            'Message': marker,
            'Fingerprint': marker,
        }]
        result = normalize_report('gitleaks', report, {'tool_version': 'v8.30.1'})
        serialized = json.dumps(result)
        self.assertNotIn(marker, serialized)
        for field in ('Secret', 'Match', 'Message', 'Fingerprint'):
            self.assertNotIn(field, serialized)
        self.assertEqual(result['findings'][0]['path'], 'src/example.py')
        self.assertEqual(result['findings'][0]['line'], 7)
        self.assertEqual(result['tool_version'], 'v8.30.1')

    def test_invalid_paths_are_discarded_and_empty_report_is_valid(self):
        result = normalize_report('gitleaks', [{
            'RuleID': 'generic-api-key',
            'File': '../outside.txt',
            'StartLine': 1,
        }])
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['finding_count'], 0)
        self.assertEqual(normalize_report('gitleaks', [])['status'], 'empty')
        with self.assertRaisesRegex(ValueError, 'Formato Gitleaks'):
            normalize_report('gitleaks', {'Findings': 'invalid'})


class AdapterCommonTests(unittest.TestCase):
    def test_each_import_gets_a_distinct_execution_id(self):
        report = {'site': [{'alerts': []}]}
        first = normalize_report('zap', report)
        second = normalize_report('zap', report)
        self.assertNotEqual(first['execution_id'], second['execution_id'])

    def test_unknown_tool_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Herramienta no admitida'):
            normalize_report('unknown', {})

    def test_each_adapter_caps_oversized_finding_sets(self):
        zap = {'site': [{'alerts': [{'name': f'zap-{i}'} for i in range(501)]}]}
        semgrep = {'results': [{'check_id': f'rule-{i}', 'path': 'src/file.py'} for i in range(501)]}
        trivy = {'Results': [{'Target': 'lock.file', 'Vulnerabilities': [
            {'VulnerabilityID': f'CVE-2099-{i:04d}'} for i in range(501)
        ]}]}
        gitleaks = [{
            'RuleID': 'generic-api-key',
            'File': f'src/file-{i}.py',
            'StartLine': i + 1,
        } for i in range(501)]
        for tool, report in (
            ('zap', zap),
            ('semgrep', semgrep),
            ('trivy', trivy),
            ('gitleaks', gitleaks),
        ):
            with self.subTest(tool=tool):
                result = normalize_report(tool, report)
                self.assertEqual(result['finding_count'], 500)
                self.assertTrue(result['truncated'])


if __name__ == '__main__':
    unittest.main()
