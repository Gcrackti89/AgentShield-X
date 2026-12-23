import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentshield.agents import GeminiEnricher, evidence_validator
from agentshield.workflow import resume, run_until_human

ROOT = Path(__file__).resolve().parents[1]


class TestWorkflow(unittest.TestCase):
    def setUp(self):
        self.db = str(Path(tempfile.mkdtemp()) / "cp.db")

    def test_offline_interrupt_and_resume_same_thread(self):
        out = run_until_human({"fixture_dir": str(ROOT / "fixtures")}, "t1", self.db,
                              GeminiEnricher())  # no key -> deterministic
        self.assertTrue(out["interrupted"])
        st = out["state"]
        self.assertEqual(len(st["findings"]), 9)
        self.assertTrue(st["reviews"] and all(r["source"] == "deterministic" for r in st["reviews"]))
        self.assertTrue(st["critic"])
        self.assertEqual(len(st["graph_edges"]), 2)
        self.assertTrue(all(e["evidence"] for e in st["graph_edges"]))
        first = st["findings"][0]["finding_id"]
        final = resume({first: "approve"}, "t1", self.db, GeminiEnricher())
        self.assertIn("Human-approved remediation", final["report"])
        self.assertIn(first, final["report"])

    def test_gemini_mocked_enrichment_only_high_critical(self):
        os.environ["GEMINI_ENABLED"] = "true"
        try:
            client = MagicMock()
            client.models.generate_content.return_value.text = "Mocked Gemini risk explanation."
            enricher = GeminiEnricher(client=client, model="test-model")
            out = run_until_human({"fixture_dir": str(ROOT / "fixtures")}, "t2", self.db, enricher)
            sources = [r["source"] for r in out["state"]["reviews"]]
            self.assertIn("gemini", sources)
            self.assertIn("deterministic", sources)  # medium findings stay offline
            self.assertGreater(enricher.calls, 0)
        finally:
            os.environ.pop("GEMINI_ENABLED", None)

    def test_validator_rejects_raw_secret_and_missing_evidence(self):
        bad = [{"finding_id": "F-1", "path": "a.py", "evidence_redacted": "sk-" + "a" * 24},
               {"finding_id": "F-2", "path": "", "evidence_redacted": ""},
               {"finding_id": "F-3", "path": "b.py", "evidence_redacted": "[REDACTED]"}]
        kept, rejected = evidence_validator(bad)
        self.assertEqual([k["finding_id"] for k in kept], ["F-3"])
        self.assertEqual(len(rejected), 2)


if __name__ == "__main__":
    unittest.main()
