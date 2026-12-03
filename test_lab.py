import unittest
from server import run_lab

class LaboratoryTests(unittest.TestCase):
    def setUp(self):
        self.results = run_lab()
    def test_count(self):
        self.assertEqual(len(self.results), 4)
    def test_sql_parameter_binding(self):
        self.assertIn('error de sintaxis', self.results[0]['weak'])
        self.assertIn('1 registro', self.results[0]['strong'])
    def test_tenant_isolation(self):
        self.assertIn('True', self.results[1]['weak'])
        self.assertIn('False', self.results[1]['strong'])
    def test_location_freshness(self):
        self.assertIn('desactualizado', self.results[2]['strong'])
    def test_error_handling(self):
        self.assertIn('invalid literal', self.results[3]['weak'])
        self.assertEqual(self.results[3]['strong'], 'Respuesta controlada: Entrada inválida')

if __name__ == '__main__':
    unittest.main()
