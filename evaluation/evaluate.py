"""SandScope evaluation (Person 5).

Compares each run's detection_results.json with the answer key in test_cases.json and writes
evaluation_results.json plus evaluation_table.md (the tables for the report).

Definitions (team guide, Role 5):
  detected        = the indicator appears with medium or high confidence (low hints do not count)
  detection rate  = techniques detected / techniques performed, per technique and overall
  false positive  = a harmless program whose final score is above 0

Run folders are <runs>/<file stem>-ours and <runs>/<file stem>-existing, as analyze.py writes them.
A case with no run folder is listed as "not run".

Usage:  python evaluate.py --runs C:\\SandScope-Host\\logs [--cases test_cases.json] [--out <folder>]
"""
import argparse
import json
import sys
from pathlib import Path

from scoring import WEIGHTS, score_detections

MODES = ["existing", "ours"]
DETECTED_LEVELS = {"medium", "high"}
HERE = Path(__file__).resolve().parent


def load_run(runs, case, mode):
    path = Path(runs) / f"{Path(case['file']).stem}-{mode}" / "detection_results.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8-sig"))


def evaluate_case(case, detections):
    scored = score_detections(detections)
    detected = sorted({d["id"] for d in detections if d.get("confidence") in DETECTED_LEVELS})
    expected = set(case.get("expected", []))
    result = {
        "id": case["id"], "kind": case["kind"], "file": case["file"], "status": "run",
        "score": scored["score"], "label": scored["label"],
        "expected": sorted(expected), "detected": detected,
        "hit": sorted(expected & set(detected)),
        "missed": sorted(expected - set(detected)),
        "extra": sorted(set(detected) - expected),
        "low_hints": sorted({d["id"] for d in detections if d.get("confidence") == "low"}),
    }
    if case["kind"] == "harmless":
        result["false_positive"] = scored["score"] > 0
        result["fp_ids"] = sorted(r["id"] for r in scored["rows"] if r["points"] > 0)
    if case.get("checks"):
        mapped = [c for c in case["checks"] if c["indicator"] != "not covered"]
        result["checks_covered"] = len(mapped)
        result["checks_detected"] = sum(c["indicator"] in detected for c in mapped)
    return result


def evaluate(cases, runs):
    out = {}
    for mode in MODES:
        results = []
        for case in cases:
            detections = load_run(runs, case, mode)
            results.append(evaluate_case(case, detections) if detections is not None
                           else {"id": case["id"], "kind": case["kind"], "file": case["file"], "status": "not run"})
        ran = [r for r in results if r["status"] == "run"]
        tested = [r for r in ran if r["kind"] != "harmless"]
        per_technique = {}
        for tech in WEIGHTS:
            performed = [r for r in tested if tech in r["expected"]]
            hits = [r for r in performed if tech in r["hit"]]
            per_technique[tech] = {"performed_by": [r["id"] for r in performed],
                                   "detected_in": [r["id"] for r in hits],
                                   "rate": round(len(hits) / len(performed), 2) if performed else None}
        performed_total = sum(len(r["expected"]) for r in tested)
        hit_total = sum(len(r["hit"]) for r in tested)
        harmless = [r for r in ran if r["kind"] == "harmless"]
        fps = [r for r in harmless if r["false_positive"]]
        out[mode] = {
            "cases": results,
            "per_technique": per_technique,
            "overall_detection_rate": round(hit_total / performed_total, 2) if performed_total else None,
            "techniques_performed": performed_total,
            "techniques_detected": hit_total,
            "missed": [f"{r['id']}: {m}" for r in tested for m in r["missed"]],
            "harmless_run": len(harmless),
            "false_positives": [{"id": r["id"], "score": r["score"], "ids": r["fp_ids"]} for r in fps],
            "not_run": [r["id"] for r in results if r["status"] == "not run"],
        }
    return out


def fmt_rate(rate):
    return "n/a" if rate is None else f"{rate:.0%}"


def markdown(results, cases):
    ex, ours = results["existing"], results["ours"]
    performers = {}
    for c in cases:
        if c["kind"] != "harmless":
            for t in c.get("expected", []):
                performers.setdefault(t, []).append(c["id"])
    lines = ["# SandScope evaluation results", "",
             "Detected = medium or high confidence. 'Existing' = community YARA and capa rules only; "
             "'ours' = existing plus our custom rules.", "",
             "## Techniques", "",
             "| Technique | Performed by | Detected by existing rules? | Detected by ours? |",
             "|---|---|---|---|"]
    for tech in WEIGHTS:
        cells = []
        for mode in (ex, ours):
            p = mode["per_technique"][tech]
            cells.append(f"{len(p['detected_in'])}/{len(p['performed_by'])} ({fmt_rate(p['rate'])})"
                         + (f": {', '.join(p['detected_in'])}" if p["detected_in"] else ""))
        lines.append(f"| {tech} | {', '.join(performers.get(tech, []))} | {cells[0]} | {cells[1]} |")
    lines += ["", f"Overall detection rate: existing {fmt_rate(ex['overall_detection_rate'])} "
                  f"({ex['techniques_detected']}/{ex['techniques_performed']}), ours "
                  f"{fmt_rate(ours['overall_detection_rate'])} ({ours['techniques_detected']}/{ours['techniques_performed']}).", ""]
    for name, mode in (("existing", ex), ("ours", ours)):
        lines.append(f"## Per program ({name} rules)")
        lines += ["", "| Program | Kind | Score | Expected | Detected | Missed | Low hints |", "|---|---|---|---|---|---|---|"]
        for r in mode["cases"]:
            if r["status"] != "run":
                lines.append(f"| {r['id']} | {r['kind']} | not run | | | | |")
                continue
            extra = f"; Pafish: {r['checks_detected']} of {r['checks_covered']} covered checks" if "checks_covered" in r else ""
            lines.append(f"| {r['id']} | {r['kind']} | {r['score']} ({r['label']}) | {', '.join(r['expected']) or '-'} "
                         f"| {', '.join(r['detected']) or '-'} | {', '.join(r['missed']) or '-'}{extra} | {', '.join(r['low_hints']) or '-'} |")
        fp = mode["false_positives"]
        lines += ["", f"False positives: {len(fp)} of {mode['harmless_run']} harmless programs scored above 0"
                      + (": " + "; ".join(f"{f['id']} ({f['score']}, {', '.join(f['ids'])})" for f in fp) if fp else "."),
                  f"Missed techniques: {', '.join(mode['missed']) or 'none'}.",
                  f"Not run yet: {', '.join(mode['not_run']) or 'none'}.", ""]
    lines.append("Honesty note: the 6 simulators are our own programs, so they show the pipeline works; "
                 "Pafish (and Al-Khaser) are the only independent tests.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Score every run against test_cases.json")
    ap.add_argument("--runs", default=r"C:\SandScope-Host\logs", help="folder holding the run folders")
    ap.add_argument("--cases", default=str(HERE / "test_cases.json"))
    ap.add_argument("--out", default=".", help="where evaluation_results.json and evaluation_table.md go")
    args = ap.parse_args(argv)

    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))["cases"]
    results = evaluate(cases, args.runs)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "evaluation_table.md").write_text(markdown(results, cases), encoding="utf-8")
    for mode in MODES:
        m = results[mode]
        print(f"[{mode}] detection rate {fmt_rate(m['overall_detection_rate'])}, "
              f"false positives {len(m['false_positives'])}/{m['harmless_run']}, not run: {len(m['not_run'])}")
    print(f"Wrote {out / 'evaluation_results.json'} and {out / 'evaluation_table.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
