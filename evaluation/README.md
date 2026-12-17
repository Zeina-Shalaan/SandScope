# Person 5: pipeline, scoring, evaluation and report

Everything here runs on the **host** (your own computer), never inside the VM.
Install once: `pip install jinja2`

| File | What it does |
|---|---|
| `analyze.py` | Runs every step for one sample, in the plan's order (VM run, static, logs, behavior, engine, score, report). |
| `scoring.py` | Weights × confidence factor (low 0, medium 0.75, high 1.0), capped at 100, labelled Low / Medium / High. |
| `generate_report.py` + `templates/report.html` | Writes `report.html` and `report.json` in a run folder (jinja2, autoescape on). |
| `test_cases.json` | The answer key: 6 simulators, Pafish, Al-Khaser (optional) and 12 harmless programs. |
| `evaluate.py` | Compares every run with the answer key; writes `evaluation_results.json` and `evaluation_table.md`. |
| `synthetic_runs/` | Hand-made fake runs so you can work **today, without the VM**. Not real results. |
| `sample_report.html` | A sample report from the synthetic sim2 run. |
| `test_person5.py` | Self-checks. `python test_person5.py` |

## Work without the VM (start here)

```
cd evaluation
python test_person5.py
python evaluate.py --runs synthetic_runs --out synthetic_runs
python generate_report.py synthetic_runs/sim2_vm_artifacts-ours
```

## Real runs (once Person 1 has updated the VM, see ../MISSING_AND_ADDED.md)

Set once per terminal (Windows):

```
set SANDSCOPE_VMX=D:\VMs\Sandbox\Sandbox.vmx
set SANDSCOPE_SNAPSHOT=clean-baseline
```

Then, for each program in `test_cases.json`, run it twice (ours and existing rules):

```
python analyze.py sim2_vm_artifacts.exe
python analyze.py sim2_vm_artifacts.exe --no-custom-rules
python analyze.py --guest-exe C:\Windows\System32\notepad.exe
python analyze.py --guest-exe C:\Windows\System32\notepad.exe --no-custom-rules
```

- Files without a `guest_path` (simulators, Pafish, 7-Zip, SumatraPDF) must sit in
  `C:\SandScope-Host\approved_samples\` with their SHA-256 in `approval_manifest.json`.
- Programs with a `guest_path` are already inside the VM, so nothing is copied.
- Each run lands in `C:\SandScope-Host\logs\<name>-ours` or `<name>-existing`.
- To redo steps 3 to 5 without the VM (e.g. after the engine changes):
  `python analyze.py --from-logs C:\SandScope-Host\logs\sim2_vm_artifacts-ours`

When the runs are done:

```
python evaluate.py --runs C:\SandScope-Host\logs --out results
```

`results/evaluation_table.md` is the evaluation table for the report.

## Before trusting the Pafish numbers

`test_cases.json` has a **draft** Pafish check list. The plan says: run Pafish in the VM first,
read its output, and correct the `checks` list (mark each one with an indicator ID or
`not covered`). The report line is "Pafish performs N checks we cover; we detected M".

## Known limits

- Behavior parsing (Person 2's scripts) now runs on the host. Sysmon times are converted to the
  host's time zone, Procmon times stay in the VM's. Keep the VM and host on the same time zone.
- Each simulator alone scores Low (one technique). That is expected; see the plan's note under the weights.
