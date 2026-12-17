"""SandScope risk scoring (Person 5).

score = sum over detections of  weight(id) x factor(confidence),  capped at 100.
Label: Low 0-30, Medium 31-60, High 61-100 (team guide, Role 5, step 3).

Usage:  python scoring.py <run folder>      (reads detection_results.json, prints the score)
"""
import json
import sys
from pathlib import Path

# Starter weights from the team guide. If you change one, explain why in the report.
WEIGHTS = {
    "VM_REGISTRY_CHECK": 25,
    "LONG_SLEEP": 20,
    "VM_MAC_CHECK": 15,
    "DEBUGGER_CHECK": 15,
    "USER_ACTIVITY_CHECK": 15,
    "HARDWARE_CHECK": 10,
}
# low = listed in the report but worth 0 points; this keeps harmless programs at 0.
FACTORS = {"low": 0.0, "medium": 0.75, "high": 1.0}
MAX_SCORE = 100


def label(score):
    if score <= 30:
        return "Low"
    if score <= 60:
        return "Medium"
    return "High"


def score_detections(detections):
    """Returns {"score", "label", "rows"}; each row says how many points one detection added."""
    rows, total = [], 0.0
    for d in detections:
        weight = WEIGHTS.get(d.get("id"), 0)
        factor = FACTORS.get(d.get("confidence"), 0.0)
        points = weight * factor
        total += points
        rows.append({"id": d.get("id"), "confidence": d.get("confidence"),
                     "weight": weight, "factor": factor, "points": round(points, 2)})
    score = round(min(total, MAX_SCORE))
    return {"score": score, "label": label(score), "rows": rows}


def main():
    if len(sys.argv) != 2:
        print("Usage: python scoring.py <run folder>")
        return 1
    detections = json.loads((Path(sys.argv[1]) / "detection_results.json").read_text(encoding="utf-8-sig"))
    result = score_detections(detections)
    for r in result["rows"]:
        print(f"{r['id']:20} {r['confidence']:6}  {r['weight']:>3} x {r['factor']:<4} = {r['points']}")
    print(f"Risk score: {result['score']} / 100 ({result['label']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
