"""SandScope report generator (Person 5).

Reads one run folder and writes report.json and report.html into it:
    detection_results.json  (Person 4's engine)       required
    static.json             (Person 3, file name and hashes)   optional
    run_info.json           (written by analyze.py)    optional

Usage:  python generate_report.py <run folder>
Needs:  pip install jinja2
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from scoring import FACTORS, WEIGHTS, score_detections

DISCLAIMER = "These are indicators of possible evasion, not proof. A quiet program may be harmless."

# Plain-words "Why was this flagged?" text for each indicator ID.
WHY = {
    "VM_REGISTRY_CHECK": "The program looked for files, drivers or registry keys that only exist inside "
                         "a virtual machine. Malware does this to find out whether it is being analysed.",
    "VM_MAC_CHECK": "The program reads network card addresses and knows the address prefixes that "
                    "VM network cards use, a common way to spot a virtual machine.",
    "DEBUGGER_CHECK": "The program checks whether a debugger is attached, so it can behave "
                      "differently while someone is watching it.",
    "LONG_SLEEP": "The program waits for a long time, or measures time, to outlast the sandbox's "
                  "time limit or to notice that the sandbox skipped its sleep.",
    "HARDWARE_CHECK": "The program reads the CPU count, memory or disk size. Sandboxes are often "
                      "small, so evasive programs use this to spot them.",
    "USER_ACTIVITY_CHECK": "The program looks for signs of a real user, such as mouse movement or "
                           "recently opened files, which automated sandboxes usually lack.",
}
CONFIDENCE_TEXT = {
    "low": "Low confidence: one weak signal. Listed for completeness, it adds 0 points.",
    "medium": "Medium confidence: one specific signal. It counts at 0.75 of its weight.",
    "high": "High confidence: static and behavior analysis agree, or our VM really exposes what "
            "it checks. It counts at full weight.",
}


def read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return default


def build_report(folder):
    folder = Path(folder)
    detections = read_json(folder / "detection_results.json", None)
    if detections is None:
        raise FileNotFoundError(f"{folder / 'detection_results.json'} is missing or not valid JSON")
    static_file = read_json(folder / "static.json", {}).get("file", {})
    info = read_json(folder / "run_info.json", {})
    scored = score_detections(detections)

    indicators, problems = [], []
    for d, row in zip(detections, scored["rows"]):
        if not d.get("description") or not d.get("evidence"):
            problems.append(f"{d.get('id')}: missing description or evidence")
        indicators.append({
            "id": d.get("id"),
            "description": d.get("description", ""),
            "evidence_items": d.get("evidence_items") or [{"source": d.get("source", ""),
                                                            "evidence": d.get("evidence", "")}],
            "technique": d.get("technique", ""),
            "technique_name": d.get("technique_name", ""),
            "confidence": d.get("confidence", ""),
            "points": row["points"],
            "why": WHY.get(d.get("id"), "") + " " + CONFIDENCE_TEXT.get(d.get("confidence"), ""),
            "notes": d.get("notes", []),
        })
    return {
        "sample": {
            "name": static_file.get("name") or info.get("sample_name") or folder.name,
            "sha256": static_file.get("sha256") or info.get("sha256", ""),
            "md5": static_file.get("md5", ""),
            "size_bytes": static_file.get("size_bytes"),
        },
        "rules_mode": info.get("mode", ""),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "score": scored["score"],
        "label": scored["label"],
        "indicators": indicators,
        "weights": WEIGHTS,
        "factors": FACTORS,
        "problems": problems,
        "disclaimer": DISCLAIMER,
    }


def render_html(report):
    # autoescape=True: evidence comes from the sample and may contain HTML or script.
    env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=True)
    return env.get_template("report.html").render(r=report)


def write_report(folder):
    folder = Path(folder)
    report = build_report(folder)
    (folder / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (folder / "report.html").write_text(render_html(report), encoding="utf-8")
    for p in report["problems"]:
        print("WARNING:", p)
    print(f"{report['sample']['name']}: risk score {report['score']} ({report['label']}), "
          f"{len(report['indicators'])} indicators -> {folder / 'report.html'}")
    return report


def main():
    if len(sys.argv) != 2:
        print("Usage: python generate_report.py <run folder>")
        return 1
    write_report(sys.argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
