# Detection Engine (Person 4)

`detection_engine.py` takes the findings from the three analysis modules and merges them into **one list of detections**, `detection_results.json`, which Person 5 uses for scoring and the report.

```
environment_findings.json   (Person 1: what our VM gives away)
static_findings.json        (Person 3: what the sample's file contains)
behavior_findings.json      (Person 2: what the sample did while running)
            |
            v
   detection_engine.py
            |
            v
detection_results.json      (Person 5: score + report)
```

All three input files use the shared indicator format described in [docs/indicator_format.md](../docs/indicator_format.md).

---

## How to run it

```
python detection_engine.py <folder>
python detection_engine.py <folder> --env path\to\environment_findings.json --out path\to\detection_results.json
```

- `<folder>` holds `static_findings.json` and `behavior_findings.json` (the output folder of one run).
- `--env` is optional. Use it if `environment_findings.json` is stored somewhere else, since it is collected once per VM build and not once per sample.
- `--out` is optional. By default the results are written to `<folder>/detection_results.json`.

To try it on the test data:

```
python detection_engine.py fake_findings
```

```
Loaded 3 static, 3 behavior, 3 environment findings.
[HIGH  ] VM_REGISTRY_CHECK    T1497.001  from static+behavior
[MEDIUM] LONG_SLEEP           T1497.003  from static+behavior
[LOW   ] DEBUGGER_CHECK       T1622      from static
Wrote 3 detections to fake_findings\detection_results.json
```

---

## What it does, step by step

### 1. Load the files safely
Each file is read and every record is checked. The script **never crashes on bad input**:
- A missing or broken file prints a warning and counts as "no findings".
- A record is skipped, with a warning, if it is missing fields, has an unknown `id`, has a confidence other than `low`, `medium` or `high`, or has the wrong `source` (for example a `behavior` record inside the static file).

### 2. Group by id
All records about the same trick (for example every `VM_REGISTRY_CHECK` record) are combined into one detection.

### 3. Keep all evidence, drop duplicates
Evidence from every module is kept. If the same module reports the exact same evidence twice, only one copy is kept.

### 4. Map to MITRE ATT&CK
Each id gets its official technique code from one fixed table, so all modules agree:

| id | ATT&CK | Meaning |
|---|---|---|
| `VM_REGISTRY_CHECK` | T1497.001 | Checks whether it's running in a VM |
| `VM_MAC_CHECK` | T1497.001 | Checks whether it's running in a VM |
| `HARDWARE_CHECK` | T1497.001 | Checks whether it's running in a VM |
| `USER_ACTIVITY_CHECK` | T1497.002 | Checks whether a real human is using the PC |
| `LONG_SLEEP` | T1497.003 | Waits out the sandbox's time limit |
| `DEBUGGER_CHECK` | T1622 | Checks whether it's being debugged |

If a module wrote a different code, the engine corrects it and adds a note.

### 5. Decide the confidence
This is the core logic:

1. **Start from the highest confidence** that static or behavior gave.
2. **Static and behavior both saw it → `high`.** One module found it in the code and the other saw the program actually do it.
3. **`LONG_SLEEP` is a special case.** A program that runs for a long time doing nothing might just be idle and harmless, so:
   - behavior saw a long quiet run **and** static found the `GetTickCount64` import → raised to `medium`;
   - behavior alone → stays a weak hint (with a note). `Sleep` alone never counts.
4. **Environment boost.** If our VM really exposes what the sample checks for:
   - a `medium` detection is raised to `high`;
   - a `low` detection is **not** raised and only gets a note. This stops a harmless program with a weak hint from being flagged.

> Environment records **never** create a detection on their own. Our VM looking like a VM says nothing about the sample.

Every decision is written in the detection's `notes`, so you can always see *why* a confidence was chosen.

### 6. Save
The merged list is written to `detection_results.json`, and a one-line summary per detection is printed.

---

## Output format

Each detection looks like this (a real result from `fake_findings`):

```json
{
  "id": "VM_REGISTRY_CHECK",
  "source": "static+behavior",
  "sources": ["static", "behavior"],
  "technique": "T1497.001",
  "technique_name": "Virtualization/Sandbox Evasion: System Checks",
  "description": "The program accessed a VM driver file.",
  "evidence": "[static] String: VBoxMouse.sys; String: vmmouse.sys || [behavior] CreateFile C:\\Windows\\System32\\drivers\\vmmouse.sys SUCCESS by sim2_vm_artifacts.exe",
  "evidence_items": [
    { "source": "static",   "evidence": "String: VBoxMouse.sys; String: vmmouse.sys" },
    { "source": "behavior", "evidence": "CreateFile C:\\Windows\\System32\\drivers\\vmmouse.sys SUCCESS by sim2_vm_artifacts.exe" }
  ],
  "confidence": "high",
  "notes": [
    "Static and behavior analysis agree (raised to high).",
    "Our VM could be recognized by this check (environment module shows it exposes this)."
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Which evasion trick |
| `source` / `sources` | Which modules saw it (as text, and as a list) |
| `technique` / `technique_name` | MITRE ATT&CK code and name |
| `description` | Short explanation (behavior's wording is preferred, then static's) |
| `evidence` / `evidence_items` | All evidence, as one string and as a list |
| `confidence` | Final `low`, `medium` or `high` |
| `notes` | Why the confidence was raised, or what was corrected |

**For Person 5:** read `confidence` for scoring and `evidence` / `notes` for the report text.

---

## Example of the confidence rules

| Static says | Behavior says | Environment | Result |
|---|---|---|---|
| `VM_REGISTRY_CHECK` low | `VM_REGISTRY_CHECK` medium | VM exposes it | **high** (both agree) |
| `GetTickCount64` import | `LONG_SLEEP` low (quiet 60 s) | — | **medium** (confirmed by the import) |
| `DEBUGGER_CHECK` low | nothing | — | **low** (one weak hint) |
| nothing | nothing | VM exposes a MAC check | **no detection** (environment alone never counts) |

---

## Files

| File | What it is |
|---|---|
| `detection_engine.py` | The engine |
| `test_detection_engine.py` | Tests for the rules above |
| `fake_findings/` | Sample input files and the expected `detection_results.json` |
