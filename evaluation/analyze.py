"""SandScope pipeline (Person 5): runs every step for one sample, in the plan's order.

  1+2. run_sample.py (Person 1) restores the VM, runs run_inside.bat, which does the
       static analysis (Person 3) and the Procmon/Sysmon capture (Person 2), and copies
       the logs back to the host. The VM is restored to the clean snapshot afterwards.
  3.   parse_logs.py + behavior_analyzer.py (Person 2) -> behavior_findings.json
  4.   detection_engine.py (Person 4)                  -> detection_results.json
  5.   scoring + generate_report.py (Person 5)         -> report.html, report.json

Usage (on the host):
  python analyze.py sim2_vm_artifacts.exe                 file from Host/approved_samples
  python analyze.py --guest-exe C:\\Windows\\System32\\notepad.exe   program already in the VM
  python analyze.py sim2_vm_artifacts.exe --no-custom-rules        community rules only
  python analyze.py --from-logs <folder> --name sample.exe         redo steps 3-5 only, no VM

The run folder is <logs>/<name>-ours or <name>-existing (existing = community rules only);
evaluate.py looks for exactly these folder names.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PARSE_LOGS = REPO / "guest-files" / "parse_logs.py"
BEHAVIOR = REPO / "guest-files" / "behavior_analyzer.py"
ENGINE = REPO / "detection-engine" / "detection_engine.py"
ENV_FINDINGS = REPO / "guest-files" / "environment_findings.json"
DEFAULT_LOGS = Path(r"C:\SandScope-Host\logs")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_report import write_report  # noqa: E402


def run_folder(logs, name, no_custom_rules):
    return Path(logs) / f"{Path(name).stem}-{'existing' if no_custom_rules else 'ours'}"


def step(title, command):
    """Run one teammate's script; a failure is reported but the next steps still run."""
    print(f"\n=== {title} ===", flush=True)
    result = subprocess.run([sys.executable, *map(str, command)])
    if result.returncode != 0:
        print(f"WARNING: {title} exited with code {result.returncode}; continuing.")
    return result.returncode == 0


def offline_steps(out, sample_name, env_findings):
    """Steps 3 to 5: they only need the copied logs, so they can be re-run without the VM."""
    step("Step 3a: parse logs (Person 2)", [PARSE_LOGS, out, sample_name])
    if (out / "events.json").exists():
        step("Step 3b: behavior analyzer (Person 2)", [BEHAVIOR, out, sample_name])
    step("Step 4: detection engine (Person 4)", [ENGINE, out, "--env", env_findings])
    print("\n=== Step 5: score and report (Person 5) ===")
    return write_report(out)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the whole SandScope pipeline for one sample.")
    ap.add_argument("sample", nargs="?", help="approved file (name or path in Host/approved_samples)")
    ap.add_argument("--guest-exe", help="program already inside the VM, e.g. C:\\Windows\\System32\\notepad.exe")
    ap.add_argument("--no-custom-rules", action="store_true", help="community YARA rules only ('existing' column)")
    ap.add_argument("--from-logs", help="skip the VM: re-run steps 3 to 5 on this run folder")
    ap.add_argument("--name", help="sample file name, needed with --from-logs (e.g. sim2_vm_artifacts.exe)")
    ap.add_argument("--logs", default=str(DEFAULT_LOGS), help=f"where run folders go (default {DEFAULT_LOGS})")
    ap.add_argument("--env", default=str(ENV_FINDINGS), help="environment_findings.json for this VM build")
    args = ap.parse_args(argv)

    if args.from_logs:
        out = Path(args.from_logs)
        info = json.loads((out / "run_info.json").read_text(encoding="utf-8")) if (out / "run_info.json").exists() else {}
        name = args.name or info.get("sample_name")
        if not name:
            ap.error("--from-logs needs --name <sample file name>")
        offline_steps(out, name, Path(args.env))
        return 0

    if not args.sample and not args.guest_exe:
        ap.error("give a sample, --guest-exe or --from-logs")
    sys.path.insert(0, str(REPO / "Host"))
    import run_sample  # imported here: it needs VMware and SANDSCOPE_VMX, which --from-logs does not
    from getpass import getpass

    name = Path(args.sample or args.guest_exe.replace("\\", "/")).name
    out = run_folder(args.logs, name, args.no_custom_rules)
    info = {"sample_name": name, "mode": "existing" if args.no_custom_rules else "ours",
            "guest_exe": args.guest_exe, "started_utc": datetime.now(timezone.utc).isoformat()}
    if args.sample:
        sample = Path(args.sample) if Path(args.sample).exists() else run_sample.SAMPLES_DIR / Path(args.sample).name
        info["sha256"] = sha256(sample)

    run_sample.verify_host()
    # run_all.py asks once and passes it on, so a batch of runs needs no typing.
    password = os.environ.get("SANDSCOPE_VM_PASSWORD") or getpass(f"VM password for {run_sample.GUEST_USER}: ")
    print("\n=== Steps 1 and 2: static analysis + run in the VM (Persons 1, 2, 3) ===")
    run_sample.run_sample(password, out, sample_path=args.sample, guest_exe=args.guest_exe,
                          no_custom_rules=args.no_custom_rules)
    (out / "run_info.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    offline_steps(out, name, Path(args.env))
    return 0


if __name__ == "__main__":
    sys.exit(main())
