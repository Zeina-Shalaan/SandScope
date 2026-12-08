# SandScope Shared Indicator Format (FROZEN)

Owner: Person 4. Every analysis module writes a JSON file that is a **list** of
records in this format. Do not add, rename or remove fields without telling Person 4.

| Module | Owner | File |
|---|---|---|
| Environment | Person 1 | `environment_findings.json` |
| Static | Person 3 | `static_findings.json` |
| Behavior | Person 2 | `behavior_findings.json` |
| Detection engine (merged) | Person 4 | `detection_results.json` |

## Record

```json
{
  "id": "VM_REGISTRY_CHECK",
  "source": "behavior",
  "technique": "T1497.001",
  "description": "Program looked for a VM driver file",
  "evidence": "CreateFile C:\\Windows\\System32\\drivers\\vmmouse.sys by sim2_vm_artifacts.exe",
  "confidence": "medium"
}
```

| Field | Allowed values |
|---|---|
| `id` | One of the 6 IDs below |
| `source` | `environment`, `static`, `behavior` |
| `technique` | The ATT&CK ID from the table below |
| `description` | One plain sentence |
| `evidence` | The exact log line, string or import that triggered it |
| `confidence` | `low`, `medium`, `high` |

## Indicator IDs

| ID | Meaning | ATT&CK |
|---|---|---|
| `VM_REGISTRY_CHECK` | Looks for VM registry keys, files or drivers | T1497.001 |
| `VM_MAC_CHECK` | Checks the network card address prefix | T1497.001 |
| `DEBUGGER_CHECK` | Checks whether a debugger is attached | T1622 |
| `LONG_SLEEP` | Sleeps or delays to outlast the sandbox | T1497.003 |
| `HARDWARE_CHECK` | Checks CPU count, RAM or disk size | T1497.001 |
| `USER_ACTIVITY_CHECK` | Looks for mouse movement or recent files | T1497.002 |

## Confidence (same meaning for everyone)

- **low**: one weak signal (an import alone, or "long and quiet" alone). Listed in the report, scores 0.
- **medium**: one specific signal (import plus a matching string, a capa match, or the sample itself touching a VM path).
- **high**: static and behavior agree on the same indicator. Only the detection engine sets this.

## Rules

- Environment indicators describe **our VM**, not the sample. They never score on their own;
  the engine uses them only to raise the confidence of a matching sample indicator.
- `Sleep` never counts as evidence (MinGW adds it to every program).
- Behavior `LONG_SLEEP` is always `low`; the engine raises it to `medium` only when static found `GetTickCount64`.



EXPLANATION---------------------
indicator_format.md: the rulebook. It tells every teammate exactly how to write their findings, so everyone's output fits together.
static_findings.json: a fake example of what Person 3's tool says after reading a program's file.
behavior_findings.json: a fake example of what Person 2's tool says after watching a program run.
environment_findings.json: a fake example of what Person 1's tool says about our VM, meaning which clues it gives away.