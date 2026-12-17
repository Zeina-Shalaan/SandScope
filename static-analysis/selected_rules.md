# Selected community YARA rules (Person 3)

Source: Yara-Rules/rules, `antidebug_antivm/antidebug_antivm.yar` (master branch, downloaded 2 Dec 2026, GPL-2.0).
We kept 18 rules, copied unchanged into `rules/community/antidebug_antivm_selected.yar`.
They were chosen because each one looks for a VM, sandbox, debugger or hardware check, and because each one maps to one of our indicator IDs.

| # | Rule | What it looks for | Why we chose it | Indicator ID |
|---|------|-------------------|-----------------|--------------|
| 1 | Check_VBox_Guest_Additions | The registry key `SOFTWARE\Oracle\VirtualBox Guest Additions` | This is the exact key in our answer key (row 2) and our VM really has it | VM_REGISTRY_CHECK |
| 2 | Check_VBox_Description | `HARDWARE\Description\System` + `SystemBiosVersion` + `VBOX` | Malware reads the BIOS version from the registry to spot VirtualBox. All three strings must be present, so false alarms are rare | VM_REGISTRY_CHECK |
| 3 | Check_VBox_DeviceMap | The SCSI disk registry path + `Identifier` + `VBOX` | Checks the disk name in the registry, a common VirtualBox test. Needs all three strings | VM_REGISTRY_CHECK |
| 4 | Check_VBox_VideoDrivers | `SystemBiosVersion` path + `VideoBiosVersion` + `VIRTUALBOX` | Same idea using the video BIOS, a second VirtualBox registry check | VM_REGISTRY_CHECK |
| 5 | Check_VMWare_DeviceMap | The SCSI disk registry path + `Identifier` + `VMware` | Covers the same disk check for VMware, so we are not VirtualBox-only | VM_REGISTRY_CHECK |
| 6 | Check_VmTools | The registry key `SOFTWARE\VMware, Inc.\VMware Tools` | The best-known VMware registry check | VM_REGISTRY_CHECK |
| 7 | Check_Qemu_Description | BIOS version registry path + `QEMU` | Covers a third hypervisor (QEMU) used by many sandboxes | VM_REGISTRY_CHECK |
| 8 | antivm_bios | BIOS registry paths + `RegQueryValue` + `SystemBiosVersion`/`VideoBiosVersion`/`SystemManufacturer` | Catches BIOS checks in general, even when the VM name is hidden or built at run time | VM_REGISTRY_CHECK |
| 9 | antivm_virtualbox | `VBoxService.exe` | Malware looks for this VirtualBox process. Our VM runs it | VM_REGISTRY_CHECK |
| 10 | vmdetect_misc | VM driver, service and process names (VBoxMouse, vmhgfs.sys, ...) and VM MAC prefixes such as `08:00:27` | The widest VM list in the file. It needs 2 matches, which cuts false alarms compared with `vmdetect` (1 match). It is the only community rule that covers MAC prefixes | VM_REGISTRY_CHECK, VM_MAC_CHECK |
| 11 | WMI_VM_Detect | A WMI query on `Win32_VideoController` + a VM video card name | Detects VM checks done through WMI instead of the registry, a different technique | VM_REGISTRY_CHECK |
| 12 | Check_Dlls | 2 or more sandbox DLL names (`sbiedll.dll`, `api_log.dll`, `dir_watch.dll`, ...) | Malware checks whether sandbox monitoring DLLs are loaded in its process | VM_REGISTRY_CHECK |
| 13 | antisb_sandboxie | `SbieDLL.dll` | The guide lists SbieDll as an interesting string. This is the Sandboxie check | VM_REGISTRY_CHECK |
| 14 | Check_DriveSize | `\\.\PhysicalDrive0` + the disk-size control code + `CreateFileA` and `DeviceIoControl` imports | Sandboxes often have small disks. This is a hardware check that does not use our flagged imports | HARDWARE_CHECK |
| 15 | Check_Debugger | Imports both `IsDebuggerPresent` and `CheckRemoteDebuggerPresent` | Needing two debugger imports is stronger than one, because the C runtime alone imports `IsDebuggerPresent` | DEBUGGER_CHECK |
| 16 | DebuggerCheck__QueryInfo | `QueryInformationProcess` | A deeper debugger check (NtQueryInformationProcess with ProcessDebugPort) that `IsDebuggerPresent` rules miss | DEBUGGER_CHECK |
| 17 | Check_FindWindowA_iat | `FindWindowA` import + `OLLYDBG` or `WinDbgFrameClass` | Looks for a debugger window by name. Needs both the import and the name | DEBUGGER_CHECK |
| 18 | anti_dbgtools | Names of analysis tools (procmon.exe, wireshark.exe, ollydbg.exe, ...) | Malware hides when it sees analysis tools running. Our sandbox runs Procmon, so this matters to us | DEBUGGER_CHECK |

## Rules we left out, and why

- **vmdetect**: fires on any 1 of about 70 short strings such as `vmware` or `005056`, so it matches many normal files.
- **anti_dbg, Check_OutputDebugStringA_iat, DebuggerCheck__RemoteAPI and the other one-string naxonez rules**: one import or API name alone. Many normal programs have these (low confidence by our own rules).
- **SEH_*, DebuggerPattern_***: match normal compiler code patterns, not evasion.
- **disable_antivirus, disable_firewall, disable_uax, disable_registry, disable_dep, disable_taskmanager, win_hook, check_patchlevel**: about defense tampering or hooking, not VM, sandbox or debugger checks.
- **antisb_joesanbox, antisb_anubis, antisb_cwsandbox, antisb_threatExpert**: target old commercial sandboxes by product ID, or (ThreatExpert) only `dbghelp.dll`, which most programs load.
- **Check_UserNames, Check_FilePaths**: need all of several strings at once, so they almost never fire. **Check_Wine**: we do not use Wine.
- Rules the repo itself commented out for high false positives (for example DebuggerTiming__Ticks) are not active and were not used.

## Limits (for the report)

Anti-VM strings also appear in legitimate software, such as VM tools, installers and security products, so these matches are clues, not proof. Static rules also miss packed or obfuscated samples.
