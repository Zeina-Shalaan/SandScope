# What was missing for Person 5, and what was added

Compared against "SandScope - Team Guide and Implementation Plan V2" (Role 5, Part 5, Part 7B).

## Person 5's own deliverables (all were missing, now in `evaluation/`)

| Plan item | Status |
|---|---|
| `analyze.py` (runs every step in order) | Added |
| `test_cases.json` (answer key, 10+ harmless programs) | Added: 6 simulators, Pafish, Al-Khaser (optional), 12 harmless programs |
| Synthetic findings to build against before the VM works | Added: `evaluation/synthetic_runs/` |
| Scoring (weights × confidence, cap 100, Low/Medium/High) | Added: `scoring.py` |
| `evaluate.py` + evaluation results | Added: writes `evaluation_results.json` and `evaluation_table.md` |
| `generate_report.py` (report.html + report.json, jinja2 autoescape, "Why was this flagged?", fixed disclaimer) | Added |
| "Existing vs ours" rules comparison | Added: `--no-custom-rules` switch passed from `analyze.py` down to Person 3's script |

## Blockers in the other parts (fixed, owners please review)

| File (owner) | Problem | Fix |
|---|---|---|
| `Host/run_sample.py` (Person 1) | Only checked the setup; "Sample execution remains disabled". Nothing could reach Person 5. | Added a real run: restore snapshot, start, wait for Windows, validate (refuses on FAIL), copy sample in, run `run_inside.bat`, copy the logs back, always power off and restore. The old check still runs with no arguments. Snapshot name can be set with `SANDSCOPE_SNAPSHOT`. |
| `guest-files/run_inside.bat` (Persons 1/2) | `start /wait` hangs forever on Notepad and every other harmless program that does not exit by itself. | Waits at most 120 s (the plan's minimum), then ends the sample. Accepts a 3rd argument `--no-custom-rules`. |
| `static-analysis/person3_static.bat` (Person 3) | No way to turn the custom rules off. | Passes the 3rd argument through to `static_analyze.py --no-custom-rules`. |

Persons 2, 3 and 4's Python code was not changed. Tests still pass:
`detection-engine/test_detection_engine.py`, `guest-files/test_behavior_analyzer.py`, `evaluation/test_person5.py`.

## Only the team can do this (needs the VM or real files)

1. **Person 1: update the VM and retake the snapshot.** Copy the new `run_inside.bat` to `C:\SandScope\`
   and the whole `static-analysis` folder (with `rules\`) to `C:\SandScope\tools\static-analysis\`,
   create the empty folder `C:\SandScope\job\`, then retake the snapshot. Agree on one snapshot name:
   the code says `clean-baseline`, the setup guide says `SandScope-complete-baseline`.
2. **Person 1: confirm one real run end to end** with `python evaluation\analyze.py sim2_vm_artifacts.exe`
   (the plan's Week A checkpoint). This code was tested on synthetic data only, not against VMware.
3. **Person 2: finish Sysmon in the VM.** The validator still says PENDING. Runs go ahead on PENDING,
   but Sysmon events will be empty until it is installed.
4. **Person 4: hand over the 6 compiled simulators.** They are already written and were tested in the VM
   on 9 Dec (Person 4's report sections), but only the `.c` sources are in the repo, since `.exe` files are
   never committed. Person 4 shares the `.exe` files outside git (or anyone runs `simulators\build.bat`
   with MSYS2 gcc), and their SHA-256 hashes go in `Host/approved_samples/approval_manifest.json`.
5. **Team: supply the third-party programs**: `pafish64.exe`, optionally `al-khaser_x64.exe`, portable
   7-Zip (`7zFM.exe`) and SumatraPDF. Put them in `approved_samples` and add their hashes.
   The 10 Windows programs in `test_cases.json` are already in the VM and need nothing.
6. **Person 5: correct the draft Pafish check list** in `test_cases.json` from Pafish's real output.
7. **Report items**: risk scoring and evaluation sections, the demo video (Person 5's writing duties).
