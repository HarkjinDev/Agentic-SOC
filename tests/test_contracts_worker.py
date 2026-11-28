import unittest
from pydantic import ValidationError
from soc.contracts import Event, Intent, Fact
from services.worker.app import execute

class ContractsTests(unittest.TestCase):
    def test_fact_requires_evidence(self):
        with self.assertRaises(ValidationError):
            Fact(case_id='c', intent_id='i', statement='claim', confidence=1, evidence_refs=[])
    def test_mock_evidence_resolves(self):
        result = execute(Intent(case_id='c', tool='ti.lookup'))
        self.assertEqual(result.status, 'completed')
        self.assertTrue(all(ref in result.evidence for fact in result.facts for ref in fact.evidence_refs))
    def test_guard_does_not_emit_facts(self):
        for tool, status in [('ip.block', 'approval_required'), ('shell.exec', 'denied'), ('sigma.validate', 'unsupported')]:
            result = execute(Intent(case_id='c', tool=tool))
            self.assertEqual(result.status, status)
            self.assertEqual(result.facts, [])
    def test_undeclared_approval_field_rejected(self):
        with self.assertRaises(ValidationError):
            Intent(case_id='c', tool='ip.block', approved=True)
