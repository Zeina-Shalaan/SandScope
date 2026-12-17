"""SandScope detection engine (Person 4).

Merges the findings of the three analysis modules into one list of detections:

    environment_findings.json  (Person 1: what our VM gives away, collected once per VM build)
    static_findings.json       (Person 3: what the sample's file contains)
    behavior_findings.json     (Person 2: what the sample did while running)
        |
        v
    detection_results.json     (this script; Person 5 scores it and builds the report)

Steps (team guide, Role 4, Job 3):
  1. Load the three findings files.
  2. Combine records that share the same id, keeping every piece of evidence.
  3. Remove duplicates (same source and same evidence).
  4. Map each id to its MITRE ATT&CK technique ID and name.
  5. Set the confidence:
       - start from the highest confidence any sample module (static/behavior) gave;
       - LONG_SLEEP: behavior's "long and quiet" hint is raised to medium only when
         static also found GetTickCount64 (Sleep never counts);
       - any other id reported by BOTH static and behavior -> high;
       - environment boost: if our VM really exposes what the sample checks for,
         a medium detection is raised to high, with a note. A low hint is NOT raised
         (only noted), so harmless programs with weak hints still score 0.
     Environment records never become detections on their own.
  6. Save the merged list as detection_results.json.

Usage:
    python detection_engine.py <folder>
    python detection_engine.py <folder> --env path\\to\\environment_findings.json --out path\\to\\detection_results.json

<folder> holds static_findings.json and behavior_findings.json (the output folder of one run).
A missing file is treated as "no findings" and a warning is printed.
"""
import argparse
import json
import sys
from pathlib import Path

# id -> (ATT&CK technique ID, technique name)
ATTACK = {
    "VM_REGISTRY_CHECK":   ("T1497.001", "Virtualization/Sandbox Evasion: System Checks"),
    "VM_MAC_CHECK":        ("T1497.001", "Virtualization/Sandbox Evasion: System Checks"),
    "HARDWARE_CHECK":      ("T1497.001", "Virtualization/Sandbox Evasion: System Checks"),
    "USER_ACTIVITY_CHECK": ("T1497.002", "Virtualization/Sandbox Evasion: User Activity Based Checks"),
    "LONG_SLEEP":          ("T1497.003", "Virtualization/Sandbox Evasion: Time Based Checks"),
    "DEBUGGER_CHECK":      ("T1622",     "Debugger Evasion"),
}
LEVELS = ["low", "medium", "high"]
SOURCES = ["environment", "static", "behavior"]
REQUIRED = ["id", "source", "technique", "description", "evidence", "confidence"]
VM_NOTE = "Our VM could be recognized by this check (environment module shows it exposes this)."


def warn(message):
    print(f"WARNING: {message}", file=sys.stderr)


# --- Step 1: load ---------------------------------------------------------------------------
def load_findings(path, expected_source):
    """Read one findings file and keep only valid records in the shared indicator format."""
    path = Path(path)
    if not path.is_file():
        warn(f"{path} not found; treating it as no findings.")
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        warn(f"{path} could not be read ({error}); treating it as no findings.")
        return []
    if not isinstance(data, list):
        warn(f"{path} is not a list of records; treating it as no findings.")
        return []

    records = []
    for i, r in enumerate(data):
        problem = None
        if not isinstance(r, dict) or any(k not in r for k in REQUIRED):
            problem = "missing fields"
        elif r["id"] not in ATTACK:
            problem = f"unknown id {r['id']!r}"
        elif r["confidence"] not in LEVELS:
            problem = f"unknown confidence {r['confidence']!r}"
        elif r["source"] != expected_source:
            problem = f"source {r['source']!r} in the {expected_source} file"
        if problem:
            warn(f"{path.name} record {i} skipped: {problem}.")
            continue
        records.append(r)
    return records


# --- Steps 2 to 5: merge ----------------------------------------------------------------------
def raise_level(level):
    return LEVELS[min(LEVELS.index(level) + 1, len(LEVELS) - 1)]


def merge(static, behavior, environment):
    """Combine sample findings by id and set the final confidence. Returns a list of detections."""
    env_ids = {r["id"]: r for r in environment}
    by_id = {}
    for r in static + behavior:
        by_id.setdefault(r["id"], []).append(r)

    detections = []
    for indicator in ATTACK:                      # fixed, readable order
        group = by_id.get(indicator)
        if not group:
            continue

        # Steps 2 and 3: one record per id, evidence from every source, duplicates removed.
        evidence_items, seen = [], set()
        for r in group:
            key = (r["source"], str(r["evidence"]).strip())
            if key not in seen:
                seen.add(key)
                evidence_items.append({"source": r["source"], "evidence": key[1]})
        sources = sorted({r["source"] for r in group}, key=SOURCES.index)
        best = max((r["confidence"] for r in group), key=LEVELS.index)
        notes = []

        # Step 5: confidence.
        confidence = best
        if indicator == "LONG_SLEEP":
            static_tick = any("gettickcount64" in str(r["evidence"]).lower()
                              for r in group if r["source"] == "static")
            if "behavior" in sources and static_tick:
                if LEVELS.index(confidence) < LEVELS.index("medium"):
                    confidence = "medium"
                notes.append("Long quiet run confirmed by a GetTickCount64 import (raised to medium).")
            elif "behavior" in sources:
                notes.append("Long quiet run alone is only a hint: idle programs look like this too.")
        elif "static" in sources and "behavior" in sources:
            confidence = "high"
            notes.append("Static and behavior analysis agree (raised to high).")

        if indicator in env_ids:
            if confidence == "medium":
                confidence = raise_level(confidence)
                notes.append(VM_NOTE + " Raised to high.")
            else:
                notes.append(VM_NOTE)

        # Step 4: ATT&CK mapping (always from our table, so every module agrees).
        technique, technique_name = ATTACK[indicator]
        for r in group:
            if r["technique"] != technique:
                notes.append(f"{r['source']} reported technique {r['technique']}; corrected to {technique}.")

        description = next((r["description"] for s in ("behavior", "static")
                            for r in group if r["source"] == s), group[0]["description"])
        detections.append({
            "id": indicator,
            "source": "+".join(sources),
            "sources": sources,
            "technique": technique,
            "technique_name": technique_name,
            "description": description,
            "evidence": " || ".join(f"[{e['source']}] {e['evidence']}" for e in evidence_items),
            "evidence_items": evidence_items,
            "confidence": confidence,
            "notes": notes,
        })
    return detections


# --- Step 6: save -----------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(description="Merge SandScope findings into detection_results.json")
    parser.add_argument("folder", help="folder with static_findings.json and behavior_findings.json")
    parser.add_argument("--env", help="environment_findings.json (default: <folder>/environment_findings.json)")
    parser.add_argument("--out", help="output file (default: <folder>/detection_results.json)")
    args = parser.parse_args(argv)

    folder = Path(args.folder)
    static = load_findings(folder / "static_findings.json", "static")
    behavior = load_findings(folder / "behavior_findings.json", "behavior")
    environment = load_findings(Path(args.env) if args.env else folder / "environment_findings.json",
                                "environment")

    detections = merge(static, behavior, environment)
    out = Path(args.out) if args.out else folder / "detection_results.json"
    out.write_text(json.dumps(detections, indent=2), encoding="utf-8")

    print(f"Loaded {len(static)} static, {len(behavior)} behavior, {len(environment)} environment findings.")
    for d in detections:
        print(f"[{d['confidence'].upper():6}] {d['id']:20} {d['technique']:10} from {d['source']}")
    print(f"Wrote {len(detections)} detections to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
