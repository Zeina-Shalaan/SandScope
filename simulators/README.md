# SandScope Evasion Simulators (Person 4)

Six small, **harmless** C programs that perform the same "am I in a sandbox?"
checks real malware uses (Part 7B of the team guide). They are our test cases.

**Safety:** read-only checks only. No network, no registry writes, no deleting
or changing files, no persistence, no admin rights. The only file a simulator
ever writes is `marker_simN.txt` in the folder it runs from (LOOKS_REAL path).
Never run them on a personal computer or the university network: only inside the VM.

## Build (on the host)

Needs MSYS2 MinGW-w64 gcc on PATH. From this folder:

```
build.bat
```

It compiles all six and prints their SHA-256 hashes for
`Host/approved_samples/approval_manifest.json`. Compiled `.exe` files are
never committed (see `.gitignore`).

## Behaviour (all simulators)

- One `CHECK ...` line per check, then `RESULT: SANDBOX_SUSPECTED` or `RESULT: LOOKS_REAL`.
- SANDBOX_SUSPECTED: stop and do nothing else. LOOKS_REAL: write `marker_simN.txt` containing `simN continued`.
- `--force-continue` skips the decision and always takes the LOOKS_REAL path.
- Exit code 0 on both paths. Thresholds are `#define` constants at the top of each file.

## The six simulators and expected result in our VMware VM

VM: VMware Workstation, Windows 10, 2 cores, 4 GB RAM, ~59 GB disk, MAC 00:0C:29, VMware Tools installed.

| # | File | Technique | ATT&CK | Suspected when | Expected in our VM |
|---|---|---|---|---|---|
| 1 | sim1_hardware | CPU / RAM / disk size | T1497.001 | cores < 4, RAM < 8 GB or disk < 100 GB | SANDBOX_SUSPECTED |
| 2 | sim2_vm_artifacts | VM registry keys and driver files (6 items) | T1497.001 | any item exists | SANDBOX_SUSPECTED (vmmouse.sys, vmhgfs.sys) |
| 3 | sim3_mac_address | MAC vendor prefix | T1497.001 | any adapter starts 08:00:27, 00:05:69, 00:0C:29, 00:1C:14, 00:50:56 | SANDBOX_SUSPECTED (00:0C:29) |
| 4 | sim4_debugger | IsDebuggerPresent | T1622 | returns nonzero | LOOKS_REAL |
| 5 | sim5_timing | 60 s sleep timed with GetTickCount64 (takes 60 s) | T1497.003 | elapsed < 55,000 ms | LOOKS_REAL |
| 6 | sim6_user_activity | mouse moved in 10 s, files in Recent (takes 10 s) | T1497.002 | mouse unchanged or < 5 recent files | SANDBOX_SUSPECTED |

Note: the team guide's Part 7B was written for VirtualBox. In our VMware VM, simulator 2
is triggered by the VMware driver files and simulator 3 by the VMware prefix 00:0C:29.

## Expected detections (answer key for Person 5's test_cases.json)

| # | Indicator ID | Static (Person 3) | Behavior (Person 2) | Environment (Person 1) |
|---|---|---|---|---|
| 1 | HARDWARE_CHECK | imports GetSystemInfo, GlobalMemoryStatusEx, GetDiskFreeSpaceExA | none | 2 cores, 4 GB, ~59 GB |
| 2 | VM_REGISTRY_CHECK | strings VBoxMouse.sys, vmmouse.sys, VirtualBox Guest Additions | Procmon access to the 6 paths | VMware files and keys exist |
| 3 | VM_MAC_CHECK | import GetAdaptersInfo + string 00:0C:29 / 08:00:27 | none | MAC starts 00:0C:29 |
| 4 | DEBUGGER_CHECK | import IsDebuggerPresent | none | none |
| 5 | LONG_SLEEP | import GetTickCount64 | alive >= 45 s, almost no events (low) | none |
| 6 | USER_ACTIVITY_CHECK | import GetCursorPos | Procmon access to \Windows\Recent | Recent folder count |
