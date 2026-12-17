"""Self-checks for Person 5's code. Run from this folder:  python test_person5.py"""
import json
import tempfile
import unittest
from pathlib import Path

from evaluate import evaluate, evaluate_case
from generate_report import render_html, write_report
from scoring import label, score_detections

HERE = Path(__file__).resolve().parent


def det(id_, confidence, evidence="x"):
    return {"id": id_, "confidence": confidence, "description": "d", "evidence": evidence}


class ScoringTests(unittest.TestCase):
    def test_low_scores_zero(self):
        self.assertEqual(score_detections([det("VM_REGISTRY_CHECK", "low")])["score"], 0)

    def test_weights_and_factors(self):
        s = score_detections([det("VM_REGISTRY_CHECK", "high"), det("DEBUGGER_CHECK", "medium")])
        self.assertEqual(s["score"], 36)          # 25 + 15 x 0.75 = 36.25
        self.assertEqual(s["label"], "Medium")

    def test_cap_and_bands(self):
        all_high = [det(i, "high") for i in ["VM_REGISTRY_CHECK", "LONG_SLEEP", "VM_MAC_CHECK",
                                             "DEBUGGER_CHECK", "USER_ACTIVITY_CHECK", "HARDWARE_CHECK"]]
        self.assertEqual(score_detections(all_high + all_high)["score"], 100)
        self.assertEqual([label(30), label(31), label(60), label(61)], ["Low", "Medium", "Medium", "High"])


class EvaluateTests(unittest.TestCase):
    def test_low_hint_is_not_a_detection(self):
        r = evaluate_case({"id": "sim4", "kind": "simulator", "file": "sim4.exe", "expected": ["DEBUGGER_CHECK"]},
                          [det("DEBUGGER_CHECK", "low")])
        self.assertEqual(r["missed"], ["DEBUGGER_CHECK"])

    def test_harmless_false_positive(self):
        r = evaluate_case({"id": "x", "kind": "harmless", "file": "x.exe", "expected": []},
                          [det("HARDWARE_CHECK", "medium"), det("DEBUGGER_CHECK", "low")])
        self.assertTrue(r["false_positive"])
        self.assertEqual(r["fp_ids"], ["HARDWARE_CHECK"])

    def test_synthetic_runs(self):
        cases = json.loads((HERE / "test_cases.json").read_text(encoding="utf-8"))["cases"]
        ours = evaluate(cases, HERE / "synthetic_runs")["ours"]
        self.assertEqual(ours["per_technique"]["VM_REGISTRY_CHECK"]["detected_in"], ["sim2"])
        self.assertIn("sim4: DEBUGGER_CHECK", ours["missed"])
        self.assertEqual([f["id"] for f in ours["false_positives"]], ["systeminfo"])
        self.assertIn("sim1", ours["not_run"])


class ReportTests(unittest.TestCase):
    def test_evidence_is_escaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "detection_results.json").write_text(json.dumps(
                [det("VM_REGISTRY_CHECK", "medium", "<script>alert(1)</script>")]))
            report = write_report(tmp)
            html = Path(tmp, "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertEqual(report["score"], 19)
        self.assertIn("not proof", html)

    def test_missing_evidence_is_reported(self):
        report = {"sample": {"name": "a"}, "generated_utc": "", "score": 0, "label": "Low", "indicators": [],
                  "weights": {}, "factors": {"low": 0, "medium": .75, "high": 1}, "problems": [], "disclaimer": "d"}
        self.assertIn("No indicators", render_html(report))


if __name__ == "__main__":
    unittest.main(verbosity=2)
