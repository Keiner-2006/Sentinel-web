from email.message import Message
import unittest
from unittest.mock import patch

from public_web import assess_headers, observe_page


class PublicPageTests(unittest.TestCase):
    def test_values_and_absence(self):
        headers = Message()
        headers['Strict-Transport-Security'] = 'max-age=0'
        headers['X-Content-Type-Options'] = 'nosniff'
        results = {row['name']: row['status'] for row in assess_headers(headers)}
        self.assertEqual(results['HSTS'], 'Revisar')
        self.assertEqual(results['Tipo de contenido'], 'Presente')
        self.assertEqual(results['Content Security Policy'], 'No observada')

    def test_internal_address_is_rejected_before_connecting(self):
        with patch('public_web.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('127.0.0.1', 443))]):
            with self.assertRaisesRegex(ValueError, 'pública'):
                observe_page('https://example.com/')

    def test_observes_single_page_without_reading_body(self):
        address = (2, 1, 6, '', ('93.184.216.34', 443))
        with patch('public_web.socket.getaddrinfo', return_value=[address]), \
             patch('public_web.socket.create_connection') as connect, \
             patch('public_web.ssl.create_default_context') as context, \
             patch('public_web.http.client.HTTPSConnection') as client:
            conn = client.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            response.status, response.headers = 200, Message()
            self.assertEqual(len(observe_page('https://example.com/login')['headers']), 5)
            connect.assert_called_once_with(address[4], timeout=6)
            self.assertEqual(context.return_value.wrap_socket.call_args.kwargs['server_hostname'], 'example.com')
            conn.request.assert_called_once_with('GET', '/login', headers={'Connection': 'close'})
            response.read.assert_not_called()
