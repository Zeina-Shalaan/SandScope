import os
import shutil
import subprocess
import sys
from pathlib import Path
from getpass import getpass
import hashlib
import json
import argparse
import time

# ==========================================
# SandScope - Host Controller
# Person 1: Infrastructure & Environment
# ==========================================

# ==========================================
# VMware configuration
# ==========================================

# Automatically locate VMware on each teammate's computer.
VMRUN_PATH = shutil.which("vmrun")

if VMRUN_PATH is None:
    possible_paths = [
        Path(r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"),
        Path(r"C:\Program Files\VMware\VMware Workstation\vmrun.exe")
    ]

    for path in possible_paths:
        if path.is_file():
            VMRUN_PATH = str(path)
            break

if VMRUN_PATH is None:
    raise FileNotFoundError(
        "Cannot find vmrun.exe. Check VMware Workstation installation."
    )

VMRUN = Path(VMRUN_PATH)

# Each teammate specifies their own VMX location.
VMX_VALUE = os.environ.get("SANDSCOPE_VMX")

if not VMX_VALUE:
    raise RuntimeError(
        "SANDSCOPE_VMX is not configured. "
        "Set it to the full path of your Sandbox.vmx file."
    )

VMX = Path(VMX_VALUE)

# The docs call the snapshot "SandScope-complete-baseline"; set SANDSCOPE_SNAPSHOT if yours is named that.
SNAPSHOT = os.environ.get("SANDSCOPE_SNAPSHOT", "clean-baseline")
GUEST_USER = "analyst"

GUEST_DIR = r"C:\SandScope"
GUEST_VALIDATION_RUNNER = r"C:\SandScope\run_validate.bat"

GUEST_REPORT = r"C:\SandScope\baseline_validation.txt"
GUEST_EXIT = r"C:\SandScope\baseline_validation.exit"

GUEST_RUNNER = r"C:\SandScope\run_inside.bat"
GUEST_JOB = r"C:\SandScope\job"
GUEST_OUT = r"C:\SandScope\job\out"
# Files run_inside.bat leaves in the guest output folder (Persons 2 and 3).
OUTPUT_FILES = ["execution_metadata.txt", "static.json", "static_findings.json",
                "trace.csv", "sysmon.xml"]

PROJECT_DIR = Path(r"C:\SandScope-Host")
SAMPLES_DIR = PROJECT_DIR / "approved_samples"
LOGS_DIR = PROJECT_DIR / "logs"



def run_vmrun(*args, guest=False, password=None, timeout=120,
              allow_guest_exit_codes=()):
    """Execute a VMware command, optionally accepting guest exit codes."""

    command = [str(VMRUN), "-T", "ws"]

    if guest:
        if not password:
            raise RuntimeError("Guest password is required.")

        command += ["-gu", GUEST_USER, "-gp", password]

    command += list(args)

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )
    except subprocess.TimeoutExpired:
        # Re-raised without the command line, which holds the guest password.
        raise RuntimeError(f"vmrun {args[0]} did not finish within {timeout} s.") from None

    output = (result.stdout + result.stderr).strip()

    if result.returncode != 0:
        if result.returncode not in allow_guest_exit_codes:
            raise RuntimeError(
                output or f"VMware command failed: {result.returncode}"
            )

    return output



def verify_host():
    """Check host-side paths and prepare project folders."""

    if not VMRUN.is_file():
        raise FileNotFoundError(f"vmrun not found: {VMRUN}")

    if not VMX.is_file():
        raise FileNotFoundError(f"VM configuration not found: {VMX}")

    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    print("[PASS] VMware executable found.")
    print("[PASS] VM configuration found.")
    print("[PASS] Host project folders ready.")


def verify_vm():
    """Confirm that the configured VM is running."""

    output = run_vmrun("list")

    if str(VMX).lower() not in output.lower():
        raise RuntimeError("Sandbox VM is not running.")

    print("[PASS] Sandbox VM is running.")


def verify_snapshot():
    """Confirm that the expected snapshot exists."""

    output = run_vmrun("listSnapshots", str(VMX))

    if SNAPSHOT.lower() not in output.lower():
        raise RuntimeError(f"Snapshot not found: {SNAPSHOT}")

    print(f"[PASS] Snapshot exists: {SNAPSHOT}")
    print("[MANUAL] Snapshot restoration still needs confirmation.")


def verify_guest(password):
    """Test authenticated communication with the Windows guest."""

    print("\nChecking guest authentication and access...")

    output = run_vmrun(
        "directoryExistsInGuest",
        str(VMX),
        GUEST_DIR,
        guest=True,
        password=password
    )

    normalized = output.lower()

    if "not exist" in normalized or "does not exist" in normalized:
        raise RuntimeError("C:\\SandScope was not found inside the guest.")

    if "exist" not in normalized:
        raise RuntimeError(
            "Could not confirm the guest directory. "
            f"VMware response: {output}"
        )

    print("[PASS] Host authenticated with the Windows guest.")
    print("[PASS] C:\\SandScope is accessible.")


def run_guest_validation(password):
    """Run validation inside the guest and retrieve its real results."""

    print("\nRunning guest-side baseline validation...")

    # Remove previous results so an old report cannot be mistaken
    # for the result of this validation run.
    # Run the guest-side batch file directly.
	
    # Run the guest-side batch file.
    run_vmrun(
        "runProgramInGuest",
        str(VMX),
        r"C:\Windows\System32\cmd.exe",
        "/c",
        GUEST_VALIDATION_RUNNER,
        guest=True,
        password=password,
        timeout=180,
	allow_guest_exit_codes=(1, 2)
    )

    # Retrieve the report and exit-code files.
    host_report = LOGS_DIR / "baseline_validation.txt"
    host_exit = LOGS_DIR / "baseline_validation.exit"

    run_vmrun(
        "copyFileFromGuestToHost",
        str(VMX),
        GUEST_REPORT,
        str(host_report),
        guest=True,
        password=password
    )

    run_vmrun(
        "copyFileFromGuestToHost",
        str(VMX),
        GUEST_EXIT,
        str(host_exit),
        guest=True,
        password=password
    )

    if not host_report.is_file() or not host_exit.is_file():
        raise RuntimeError("Guest validation result files were not retrieved.")

    report_text = host_report.read_text(encoding="utf-8")
    exit_text = host_exit.read_text(encoding="utf-8").strip()

    try:
        exit_code = int(exit_text)
    except ValueError:
        raise RuntimeError(f"Invalid guest validation exit code: {exit_text}")

    if "RESULT:" not in report_text:
        raise RuntimeError("The retrieved report does not contain a validation result.")

    print("\n========== GUEST VALIDATION REPORT ==========")
    print(report_text)
    print("=============================================")

    print(f"\n[INFO] Guest validator exit code: {exit_code}")
    print(f"[INFO] Report saved to: {host_report}")
    print(f"[INFO] Exit code saved to: {host_exit}")

    if exit_code == 0:
        print("[PASS] Guest baseline validator reports PASS.")
    elif exit_code == 1:
        print("[FAIL] Guest baseline validator found failed checks.")
    elif exit_code == 2:
        print("[PENDING] Guest baseline is not fully verified.")
    else:
        raise RuntimeError(f"Unexpected validator exit code: {exit_code}")

    return exit_code


def wait_for_guest(password, seconds=300):
    """After a restore + start, retry until Windows answers guest commands."""
    deadline = time.time() + seconds
    while True:
        try:
            verify_guest(password)
            return
        except Exception as error:
            if time.time() > deadline:
                raise RuntimeError(f"Guest did not become ready in {seconds} s: {error}")
            time.sleep(10)


def wait_for_runner(password, host_copy, seconds=1800):
    """Poll the guest until run_inside.bat has written its last line ("Exit code: ...")."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        time.sleep(15)
        try:
            run_vmrun("copyFileFromGuestToHost", str(VMX), GUEST_OUT + "\\execution_metadata.txt",
                      str(host_copy), guest=True, password=password)
            if "Exit code:" in Path(host_copy).read_text(encoding="utf-8", errors="replace"):
                return
        except Exception:
            pass  # not written yet
    raise RuntimeError(f"run_inside.bat did not finish within {seconds} s.")


def restore_clean():
    """Power off (if running) and go back to the clean snapshot."""
    try:
        run_vmrun("stop", str(VMX), "hard", timeout=120)
    except Exception:
        pass  # already off
    run_vmrun("revertToSnapshot", str(VMX), SNAPSHOT, timeout=300)


def run_sample(password, out_dir, sample_path=None, guest_exe=None, no_custom_rules=False):
    """
    Run one file in the VM and bring its logs back to out_dir.
    sample_path: an approved host file (copied in). guest_exe: a program already
    inside the VM (e.g. C:\\Windows\\System32\\notepad.exe), nothing is copied.
    The VM is always powered off and restored to the clean snapshot afterwards.
    """
    if not sample_path and not guest_exe:
        raise RuntimeError("Give a sample file or a guest program path.")
    if sample_path:
        if not Path(sample_path).exists():  # allow a bare name from approved_samples
            sample_path = SAMPLES_DIR / Path(sample_path).name
        sample_path = verify_approved_sample(sample_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in OUTPUT_FILES:  # an old file must never pass for this run's result
        (out_dir / name).unlink(missing_ok=True)

    print(f"Restoring snapshot {SNAPSHOT} and starting the VM...")
    restore_clean()
    try:
        run_vmrun("start", str(VMX), "nogui", timeout=300)
        wait_for_guest(password)

        if run_guest_validation(password) == 1:
            raise RuntimeError("Baseline validation FAILED, refusing to run the sample.")

        if sample_path:
            try:
                run_vmrun("createDirectoryInGuest", str(VMX), GUEST_JOB, guest=True, password=password)
            except RuntimeError as error:
                if "already exists" not in str(error):  # the snapshot already has C:\SandScope\job
                    raise
            guest_sample = GUEST_JOB + "\\" + sample_path.name
            run_vmrun("copyFileFromHostToGuest", str(VMX), str(sample_path), guest_sample,
                      guest=True, password=password)
        else:
            guest_sample = guest_exe

        args = [r"C:\Windows\System32\cmd.exe", "/c", GUEST_RUNNER, guest_sample, GUEST_OUT]
        if no_custom_rules:
            args.append("--no-custom-rules")
        print(f"Running {guest_sample} in the VM (about 3 to 5 minutes)...")
        # -interactive: Procmon hangs on the hidden desktop vmrun uses otherwise.
        # -noWait: on Workstation 26H1 vmrun never returned even after the script ended (both tested 17 Dec),
        # so we start it and wait for the "Exit code:" line run_inside.bat writes as its last step.
        run_vmrun("runProgramInGuest", str(VMX), "-noWait", "-interactive", *args, guest=True,
                  password=password, allow_guest_exit_codes=tuple(range(-1, 256)) + (259,))
        wait_for_runner(password, out_dir / "execution_metadata.txt")

        for name in OUTPUT_FILES:
            try:
                run_vmrun("copyFileFromGuestToHost", str(VMX), GUEST_OUT + "\\" + name,
                          str(out_dir / name), guest=True, password=password, timeout=900)
            except Exception as error:
                print(f"[WARN] {name} not copied back: {error}")
    finally:
        print("Powering off and restoring the clean snapshot...")
        restore_clean()

    print(f"[PASS] Logs saved to {out_dir}")
    return out_dir


def main():
    parser = argparse.ArgumentParser(description="SandScope host controller")
    parser.add_argument("sample", nargs="?", help="approved file in approved_samples (omit to only check the setup)")
    parser.add_argument("--guest-exe", help="run a program that is already inside the VM instead")
    parser.add_argument("--out", help="host folder for the logs (default: logs/<name>)")
    parser.add_argument("--no-custom-rules", action="store_true", help="static analysis with community rules only")
    args = parser.parse_args()

    if args.sample or args.guest_exe:
        try:
            verify_host()
            password = getpass(f"VM password for {GUEST_USER}: ")
            name = Path(args.sample or args.guest_exe.replace("\\", "/")).stem
            run_sample(password, args.out or LOGS_DIR / name, sample_path=args.sample,
                       guest_exe=args.guest_exe, no_custom_rules=args.no_custom_rules)
        except Exception as error:
            print("\n[FAIL]", error)
            sys.exit(1)
        return
    check_setup()


def check_setup():
    print("=" * 55)
    print("SandScope - Host and Guest Baseline Verification")
    print("=" * 55)

    try:
        verify_host()
        verify_vm()
        verify_snapshot()

        print("\nEnter the Windows VM account password.")
        print("Account:", GUEST_USER)

        password = getpass("VM password: ")

        if not password:
            raise RuntimeError("No password entered.")

        verify_guest(password)

        validation_result = run_guest_validation(password)

        print("\nApproval verification (no execution):")
        sample_path = SAMPLES_DIR / "harmless_simulator.py"

        verify_approved_sample(sample_path)

        print("[PASS] Approval gate verified.")
        print("[INFO] No sample transferred or executed.")

        print("\n========== CONTROLLER SUMMARY ==========")

        if validation_result == 0:
            print("[PASS] Automated guest validation completed.")
        elif validation_result == 1:
            print("[FAIL] Baseline validation failed.")
        else:
            print("[PENDING] Baseline requires further verification.")

        print("[MANUAL] Confirm VMware snapshot restoration.")
        print("[MANUAL] Confirm network adapter is on sandbox lan.")
        print("[PENDING] Coordinate Sysmon with Person 2.")

        print("\nNo sample was transferred or executed.")
        print("Sample execution remains disabled.")

    except Exception as error:
        print("\n[FAIL]", error)
        sys.exit(1)


def verify_approved_sample(sample_path):
    """
    Accept only a regular file directly inside approved_samples,
    with a matching SHA-256 entry in approval_manifest.json.
    """

    approved_dir = SAMPLES_DIR.resolve()
    manifest_path = approved_dir / "approval_manifest.json"

    candidate = Path(sample_path).resolve()

    # Reject paths outside the approved directory.
    if candidate.parent != approved_dir:
        raise RuntimeError(
            "Rejected: sample must be directly inside approved_samples."
        )

    # Reject missing files and directories.
    if not candidate.is_file():
        raise RuntimeError("Rejected: sample file does not exist.")

    # Require an explicit approval manifest.
    if not manifest_path.is_file():
        raise RuntimeError("Rejected: approval manifest is missing.")

    try:
        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, OSError) as error:
        raise RuntimeError(f"Invalid approval manifest: {error}")

    expected_hash = manifest.get(candidate.name)

    if not isinstance(expected_hash, str):
        raise RuntimeError("Rejected: sample is not listed as approved.")

    # Calculate the actual file hash.
    sha256 = hashlib.sha256()

    with candidate.open("rb") as sample:
        for chunk in iter(lambda: sample.read(1024 * 1024), b""):
            sha256.update(chunk)

    actual_hash = sha256.hexdigest()

    if actual_hash.lower() != expected_hash.lower():
        raise RuntimeError("Rejected: SHA-256 hash does not match.")

    print(f"[PASS] Approved sample: {candidate.name}")
    print(f"[PASS] SHA-256: {actual_hash}")

    return candidate


if __name__ == "__main__":
    main()
