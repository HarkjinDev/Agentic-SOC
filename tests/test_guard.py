import unittest
from soc.guard import Decision, evaluate

class GuardTests(unittest.TestCase):
    def test_known_read_allowed(self):
        self.assertEqual(evaluate('siem.search'), Decision.ALLOW)
    def test_response_requires_approval(self):
        for tool in ('sigma.deploy', 'ip.block', 'endpoint.isolate'):
            self.assertEqual(evaluate(tool), Decision.ASK)
    def test_unknown_and_shell_denied(self):
        for tool in ('shell.exec', 'delete', '', 'SIEM.SEARCH'):
            self.assertEqual(evaluate(tool), Decision.DENY)
