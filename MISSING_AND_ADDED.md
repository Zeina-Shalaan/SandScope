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

Person 3, 17 Dec: `static_analyze.py` now ignores two capa rules (`execute anti-debugging instructions`, `check for time delay via GetTickCount`) that made Notepad a Medium DEBUGGER_CHECK in the real VM; new test added.
Persons 2 and 4's Python code was not changed.
Person 1, 17 Dec (found in the first real run): `run_sample.py` now runs `run_inside.bat` with `vmrun -noWait -interactive` (Procmon hung on the hidden desktop, and vmrun never returned after the script ended) and waits for the `Exit code:` line in `execution_metadata.txt`, and a vmrun timeout no longer prints the guest password. The VM needs UAC off (`EnableLUA=0`, else Procmon waits on a UAC prompt), its time zone equal to the host's, and the `clean-baseline` snapshot taken while running and logged in (`-interactive` needs a logged-in user). Tests still pass:
`detection-engine/test_detection_engine.py`, `guest-files/test_behavior_analyzer.py`, `evaluation/test_person5.py`.

## Only the team can do this (needs the VM or real files)

1. **Person 1: update the VM and retake the snapshot. Done (17 Dec).** UAC off, time zone Cairo, snapshot `clean-baseline` taken while running (older duplicates renamed). Copy the new `run_inside.bat` to `C:\SandScope\`
   and the whole `static-analysis` folder (with `rules\`) to `C:\SandScope\tools\static-analysis\`,
   create the empty folder `C:\SandScope\job\`, then retake the snapshot. Agree on one snapshot name:
   the code says `clean-baseline`, the setup guide says `SandScope-complete-baseline`.
2. **Person 1: confirm one real run end to end. Done (17 Dec):** Notepad scored 0; sim2 gave VM_REGISTRY_CHECK High (static+behavior), score 25. Command: `python evaluation\analyze.py sim2_vm_artifacts.exe`
   (the plan's Week A checkpoint). This code was tested on synthetic data only, not against VMware.
3. **Person 2: Sysmon in the VM. Done (17 Dec).** Installed with `guest-files/sysmon/sandscope_sysmon.xml`
   (logs event IDs 1, 3, 5, 11, 12, 13, 22 from every process). `validate_baseline.py` now checks that the
   Sysmon service is running and reports PASS. Each other copy of the VM needs the config copied to
   `C:\SandScope\tools\sysmon\` and `Sysmon64.exe -c sandscope_sysmon.xml` run from an admin prompt.
4. **Person 4: hand over the 6 compiled simulators. Done (17 Dec):** hashes match Person 4's HASHES.txt and are in `approval_manifest.json`. They are already written and were tested in the VM
   on 9 Dec (Person 4's report sections), but only the `.c` sources are in the repo, since `.exe` files are
   never committed. Person 4 shares the `.exe` files outside git (or anyone runs `simulators\build.bat`
   with MSYS2 gcc), and their SHA-256 hashes go in `Host/approved_samples/approval_manifest.json`.
5. **Team: supply the third-party programs**: `pafish64.exe`, optionally `al-khaser_x64.exe`, portable
   7-Zip (`7zFM.exe`) and SumatraPDF. Put them in `approved_samples` and add their hashes.
   The 10 Windows programs in `test_cases.json` are already in the VM and need nothing.
6. **Person 5: correct the draft Pafish check list** in `test_cases.json` from Pafish's real output.
7. **Report items**: risk scoring and evaluation sections, the demo video (Person 5's writing duties).
