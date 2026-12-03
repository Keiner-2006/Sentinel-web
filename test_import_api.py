import json
from http.client import HTTPConnection
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import server


FIXTURES = Path(__file__).parent / 'examples' / 'scanner-reports'


class ImportEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_port = server.PORT
        cls.httpd = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        server.PORT = cls.httpd.server_address[1]
        cls.base_url = f'http://127.0.0.1:{server.PORT}'
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)
        server.PORT = cls.original_port

    def post(self, tool, body, content_type='application/json'):
        request = Request(
            f'{self.base_url}/imports/{tool}',
            data=body,
            headers={'Content-Type': content_type},
            method='POST',
        )
        return urlopen(request)

    def test_all_supported_tools_import_valid_reports(self):
        for tool in ('zap', 'semgrep', 'trivy', 'gitleaks'):
            with self.subTest(tool=tool):
                with self.post(tool, (FIXTURES / f'{tool}.json').read_bytes()) as response:
                    result = json.load(response)
                self.assertEqual(result['tool'], tool)
                self.assertGreater(result['finding_count'], 0)

    def test_repeated_imports_keep_separate_execution_ids(self):
        report = (FIXTURES / 'trivy.json').read_bytes()
        with self.post('trivy', report) as first_response:
            first = json.load(first_response)
        with self.post('trivy', report) as second_response:
            second = json.load(second_response)
        self.assertNotEqual(first['execution_id'], second['execution_id'])
        first_findings = [{key: value for key, value in item.items() if key != 'observation_id'}
                          for item in first['findings']]
        second_findings = [{key: value for key, value in item.items() if key != 'observation_id'}
                           for item in second['findings']]
        self.assertEqual(first_findings, second_findings)

    def test_malformed_and_wrong_content_type_reports_are_rejected(self):
        with self.assertRaises(HTTPError) as malformed:
            self.post('semgrep', b'{invalid')
        self.assertEqual(malformed.exception.code, 400)
        malformed.exception.close()
        with self.assertRaises(HTTPError) as content_type:
            self.post('semgrep', b'{}', 'text/plain')
        self.assertEqual(content_type.exception.code, 400)
        content_type.exception.close()

    def test_upload_size_limit_is_enforced(self):
        connection = HTTPConnection('127.0.0.1', server.PORT)
        connection.putrequest('POST', '/imports/gitleaks')
        connection.putheader('Content-Type', 'application/json')
        connection.putheader('Content-Length', str(server.MAX_IMPORT_BYTES + 1))
        connection.endheaders()
        response = connection.getresponse()
        self.assertEqual(response.status, 400)
        response.read()
        connection.close()

    def test_gitleaks_response_never_contains_unapproved_report_fields(self):
        marker = 'SYNTHETIC_GITLEAKS_SECRET_VALUE_9f7d21'
        report = json.dumps([{
            'RuleID': 'generic-api-key',
            'File': 'src/example.py',
            'StartLine': 7,
            'Secret': marker,
            'Match': marker,
            'Message': marker,
            'Fingerprint': marker,
        }]).encode()
        with self.post('gitleaks', report) as response:
            normalized = response.read().decode()
        self.assertNotIn(marker, normalized)
        for field in ('Secret', 'Match', 'Message', 'Fingerprint'):
            self.assertNotIn(field, normalized)


if __name__ == '__main__':
    unittest.main()
