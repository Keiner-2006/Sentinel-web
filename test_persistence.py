import os
import json
import unittest
from unittest.mock import patch

from server import (
    StorageUnavailable,
    create_evaluation,
    get_evaluation,
    initialize_storage,
    list_evaluations,
    postgres_driver,
    update_evaluation,
    validate_snapshot,
)


class SnapshotValidationTests(unittest.TestCase):
    def test_snapshot_is_returned_without_changing_evidence(self):
        snapshot = {
            'target': 'Laboratorio',
            'zapSource': 'Informe autorizado',
            'zap': [{'name': 'Alerta', 'risk': 'Media', 'confidence': 'Alta', 'plugin': '123'}],
            'notes': 'Revisar con el equipo',
        }
        self.assertEqual(validate_snapshot(snapshot), {**snapshot, 'toolImports': [], 'reviewLinks': []})

    def test_snapshot_must_be_an_object(self):
        with self.assertRaisesRegex(ValueError, 'evaluación JSON'):
            validate_snapshot([])

    def test_zap_alert_limit_is_checked_before_saving(self):
        with self.assertRaisesRegex(ValueError, '500 alertas'):
            validate_snapshot({'zap': [{}] * 501})

    def test_snapshot_size_is_bounded(self):
        with self.assertRaisesRegex(ValueError, '2 MB'):
            validate_snapshot({'notes': 'x' * (2 * 1024 * 1024)})

    def test_nan_is_rejected_as_invalid_json(self):
        with self.assertRaisesRegex(ValueError, 'JSON inválidos'):
            validate_snapshot({'score': float('nan')})

    def test_gitleaks_secrets_are_removed_again_before_database_save(self):
        marker = 'SYNTHETIC_GITLEAKS_SECRET_VALUE_9f7d21'
        snapshot = validate_snapshot({
            'toolImports': [{
                'tool': 'gitleaks',
                'tool_version': 'v8.30.1',
                'revision': '0123456789abcdef',
                'findings': [{
                    'tool': 'gitleaks',
                    'rule': 'generic-api-key',
                    'path': 'src/example.py',
                    'line': 7,
                    'commit': '0123456789abcdef',
                    'Secret': marker,
                    'Match': marker,
                    'Fingerprint': marker,
                    'Message': marker,
                }],
                'diagnostics': [marker],
            }]
        })
        serialized = json.dumps(snapshot)
        self.assertNotIn(marker, serialized)
        for field in ('Secret', 'Match', 'Fingerprint', 'Message'):
            self.assertNotIn(field, serialized)
        self.assertEqual(snapshot['toolImports'][0]['findings'][0]['path'], 'src/example.py')

    def test_review_links_preserve_distinct_observations_from_multiple_tools(self):
        zap_id = 'e3b2cc87-96ca-4bdb-b7a1-61183f42ab68:1'
        semgrep_id = 'ba316ab1-6f05-4cad-970c-8ccf438cae6:1'
        snapshot = validate_snapshot({
            'zapReport': {'findings': [{'tool': 'zap', 'observation_id': zap_id}]},
            'toolImports': [{
                'tool': 'semgrep',
                'findings': [{'tool': 'semgrep', 'observation_id': semgrep_id}],
            }],
            'reviewLinks': [{
                'id': 'review-a1',
                'observation_ids': [zap_id, semgrep_id],
            }],
        })
        self.assertEqual(snapshot['reviewLinks'][0]['observation_ids'], [zap_id, semgrep_id])

    def test_review_links_reject_unknown_or_same_tool_observations(self):
        with self.assertRaisesRegex(ValueError, 'inexistentes'):
            validate_snapshot({'reviewLinks': [{'id': 'review-a1', 'observation_ids': ['missing', 'other']}]})
        with self.assertRaisesRegex(ValueError, 'herramientas distintas'):
            validate_snapshot({
                'toolImports': [{
                    'tool': 'semgrep',
                    'findings': [
                        {'observation_id': 'same-tool:1'},
                        {'observation_id': 'same-tool:2'},
                    ],
                }],
                'reviewLinks': [{
                    'id': 'review-a1',
                    'observation_ids': ['same-tool:1', 'same-tool:2'],
                }],
            })


class PostgreSQLConfigurationTests(unittest.TestCase):
    def test_portable_mode_reports_missing_database_configuration(self):
        with patch.dict(os.environ, {'DATABASE_URL': ''}):
            with self.assertRaisesRegex(StorageUnavailable, 'no está configurado'):
                postgres_driver()


@unittest.skipUnless(os.environ.get('DATABASE_URL'), 'Define DATABASE_URL para ejecutar la prueba PostgreSQL.')
class PostgreSQLRoundTripTests(unittest.TestCase):
    def test_evaluation_survives_database_round_trip(self):
        initialize_storage()
        zap_observation = 'e3b2cc87-96ca-4bdb-b7a1-61183f42ab68:1'
        gitleaks_observation = 'a1f26136-3731-4f34-9b6b-1e1dcf912210:1'
        snapshot = {
            'project': 'Sentinel Web v0.1',
            'target': 'ZAP laboratorio',
            'zapSource': 'Ejemplo de prueba autorizado',
            'zap': [{'name': 'CSP', 'risk': 'Media', 'confidence': 'Alta', 'cwe': '693', 'plugin': '10038'}],
            'zapReport': {'findings': [{'tool': 'zap', 'observation_id': zap_observation}]},
            'notes': 'Evidencia conservada',
            'controls': [{'ref': 'A01:2025', 'name': 'Autorización', 'status': 'Pendiente'}],
            'reviewLinks': [{
                'id': 'review-a1',
                'observation_ids': [zap_observation, gitleaks_observation],
            }],
            'toolImports': [{
                'schema_version': '1.0',
                'execution_id': 'a1f26136-3731-4f34-9b6b-1e1dcf912210',
                'tool': 'gitleaks',
                'tool_version': 'v8.30.1',
                'revision': '0123456789abcdef',
                'imported_at': '2026-12-03T15:00:00+00:00',
                'status': 'complete',
                'source_count': 1,
                'finding_count': 1,
                'truncated': False,
                'diagnostics': ['discard this arbitrary field'],
                'findings': [{
                    'tool': 'gitleaks',
                    'observation_id': gitleaks_observation,
                    'rule': 'generic-api-key',
                    'path': 'src/example.py',
                    'line': 7,
                    'commit': '0123456789abcdef',
                    'Secret': 'SYNTHETIC_GITLEAKS_SECRET_VALUE_9f7d21',
                }],
            }],
        }
        snapshot = validate_snapshot(snapshot)
        created = create_evaluation(snapshot)
        try:
            recovered = get_evaluation(created['id'])
            self.assertEqual(recovered['snapshot'], snapshot)

            changed_snapshot = {**snapshot, 'notes': 'Evaluación revisada'}
            updated = update_evaluation(created['id'], changed_snapshot)
            self.assertIsNotNone(updated)
            self.assertEqual(get_evaluation(created['id'])['snapshot'], changed_snapshot)
            self.assertTrue(any(item['id'] == created['id'] for item in list_evaluations()))
        finally:
            pg = postgres_driver()
            connection = pg.connect(os.environ['DATABASE_URL'])
            try:
                with connection:
                    with connection.cursor() as cursor:
                        cursor.execute('DELETE FROM sentinel_evaluations WHERE id = %s', (created['id'],))
            finally:
                connection.close()


if __name__ == '__main__':
    unittest.main()
