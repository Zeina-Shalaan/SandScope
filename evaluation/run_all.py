"""Run every program in test_cases.json through analyze.py, twice (ours + existing rules).

Asks for the VM password once. Skips runs that already have detection_results.json,
so it can be stopped (Ctrl+C) and started again. Skips files that are not available
(not in approved_samples and no guest_path), e.g. Pafish if it was not supplied.

Usage (on the host):  python run_all.py            all cases
                      python run_all.py sim1 notepad   only these case ids
                      python run_all.py --ours-only    skip the "existing rules" runs (half the time)
"""
import os
import sys
from getpass import getpass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import json  # noqa: E402
import analyze  # noqa: E402

SAMPLES = Path(r"C:\SandScope-Host\approved_samples")


def main():
    cases = json.loads((HERE / "test_cases.json").read_text(encoding="utf-8"))["cases"]
    ours_only = "--ours-only" in sys.argv
    wanted = {a for a in sys.argv[1:] if a != "--ours-only"}
    if wanted:
        cases = [c for c in cases if c["id"] in wanted]
    if not os.environ.get("SANDSCOPE_VM_PASSWORD"):
        os.environ["SANDSCOPE_VM_PASSWORD"] = getpass("VM password for analyst: ")
    done, skipped, failed = [], [], []
    for case in cases:
        guest = case.get("guest_path")
        if not guest and not (SAMPLES / case["file"]).is_file():
            skipped.append(f"{case['id']} (file not in approved_samples)")
            continue
        for existing in ((False,) if ours_only else (False, True)):
            folder = analyze.run_folder(analyze.DEFAULT_LOGS, case["file"], existing)
            label = f"{case['id']} ({'existing' if existing else 'ours'})"
            if (folder / "detection_results.json").is_file():
                skipped.append(f"{label} (already done)")
                continue
            args = ["--guest-exe", guest] if guest else [case["file"]]
            if existing:
                args.append("--no-custom-rules")
            print(f"\n##### {label} #####", flush=True)
            try:
                analyze.main(args)
                done.append(label)
            except Exception as error:  # one failed run must not stop the batch
                print(f"FAILED: {label}: {error}")
                failed.append(label)
    print("\n===== Summary =====")
    print("Done:", ", ".join(done) or "-")
    print("Skipped:", ", ".join(skipped) or "-")
    print("Failed:", ", ".join(failed) or "-")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
