Person 2 – Dynamic Analysis and Behavior Detection

1. Role Overview

My responsibility in the SandScope project was the dynamic analysis part: recording what a program actually does when it runs inside the sandbox, and detecting behavior that shows it is trying to find out whether it is being analyzed.

This involved installing and verifying the monitoring tools inside the virtual machine, adding log capture to the guest-side execution script, and developing two Python components: a log collector that combines and filters the recorded activity, and a behavior analyzer that turns suspicious activity into indicators.

The main objective was to give the team a reliable record of each sample's behavior, together with a list of evasion indicators in the shared indicator format, which the detection engine can combine with the static and environment findings.

2. Monitoring Tools

I used two Sysinternals tools, because neither of them sees everything on its own.

Sysmon (System Monitor): Writes Windows events for important system activity. The events used in this project are:
- Event ID 1: process created
- Event ID 3: network connection
- Event ID 5: process ended
- Event ID 11: file created
- Event ID 12 and 13: registry key or value created or changed
- Event ID 22: DNS query

Sysmon gives a reliable process tree, because every process-start event includes the process ID and its parent's process ID.

Process Monitor (Procmon): Records every file and registry operation, including reads such as RegOpenKey, RegQueryValue, CreateFile and QueryOpen, together with the result (for example SUCCESS or NAME NOT FOUND).

Procmon is needed because Sysmon does not log reads. Most virtual machine checks are reads ("does this VMware registry key exist?"), so they are only visible in Procmon.

3. Sysmon Installation and Verification

I installed Sysmon inside the Windows virtual machine using the SwiftOnSecurity community configuration, which filters out common Windows background noise.

The setup included:
- Placing the configuration file (sysmonconfig-export.xml) in C:\SandScope\tools\sysmon.
- Installing Sysmon from an administrator command prompt: sysmon64 -accepteula -i sysmonconfig-export.xml.
- Confirming that the Sysmon64 service is running (sc query Sysmon64).
- Confirming that the log Microsoft-Windows-Sysmon/Operational receives events.

During verification, Event Viewer at first only showed events 11 and 12, which come from Windows background activity. I queried the log directly with wevtutil for Event ID 1 and confirmed that program starts were logged, using Notepad as a known harmless test program.

The clean baseline snapshot should be updated so that Sysmon is part of the starting state of every analysis.

4. Log Capture – run_inside.bat

I extended the guest-side execution script run_inside.bat so that every run records the sample's activity automatically.

The script now:
- Deletes the previous run's log files.
- Clears the Sysmon log, so the export contains only the current run.
- Starts Procmon minimized, writing to trace.pml, and waits until it is actually recording so the sample's first actions are not missed.
- Runs the sample.
- Stops Procmon and converts the recording to trace.csv.
- Exports the Sysmon log to sysmon.xml.

Two problems were found and fixed during testing:
- The first Sysmon export could not be read ("Encoding error"). The export was written in the console's old character encoding, which breaks on characters such as the ® in "Microsoft® Windows®", and the file had no single root element. This was fixed by exporting in UTF-16 (/uni:true) with an <Events> root element (/e:Events).
- In one test run, the Procmon trace from the previous run was reused by mistake (the event count was identical to the run before), which made the program look clean. The script now deletes old log files before every run, so a failed capture shows up as a missing file instead of silently reusing old data.

5. Python Components

5.1 Log Collector – parse_logs.py

Developed a Python script that reads trace.csv (Procmon) and sysmon.xml (Sysmon) and combines them into one structured, time-sorted file named events.json.

The script:
- Keeps only useful operations (process start and end, file and registry access, network activity) and drops noise such as thread events.
- Converts both sources into the same event format (time, source, type, process ID, process name, path, result, detail).
- Converts Sysmon's UTC times to the virtual machine's local time, so events from both tools are on one clock.

5.2 Filtering to the Sample

Windows and VMware Tools (vmtoolsd.exe) constantly access VMware paths and the Recent folder. Without filtering, every program, even Notepad, would be flagged.

The log collector therefore keeps only the events of the sample and the processes it started. It finds the sample's process-start event, then follows the parent and child process IDs until no new process is found. All events are still saved separately in events_all.json for debugging.

For the Notepad test, this reduced 12,843 recorded events to the 25 that belong to Notepad.

5.3 Behavior Analyzer – behavior_analyzer.py

Developed a Python script that checks the filtered events for evasion patterns and writes the results to behavior_findings.json in the shared indicator format (id, source, technique, description, evidence, confidence).

Pattern | Indicator | MITRE ATT&CK | Confidence
The sample accesses a file or registry path containing VBox, VirtualBox, vmmouse, vmhgfs, VMware or vmtools | VM_REGISTRY_CHECK | T1497.001 | Medium
The sample stays alive 45 seconds or more with almost no activity (20 events or fewer) after its first 5 seconds | LONG_SLEEP | T1497.003 | Low
The sample accesses the Recent files folder or the RecentDocs registry key | USER_ACTIVITY_CHECK | T1497.002 | Low

The evidence of each finding is the exact log line that triggered it, so anyone can check it. LONG_SLEEP and USER_ACTIVITY_CHECK are low confidence because harmless programs can also do them (an idle window, or a file-open dialog).

Example finding (from the analyzer's self-check with a simulated evasive sample; to be replaced by a real simulator result):

{
  "id": "VM_REGISTRY_CHECK",
  "source": "behavior",
  "technique": "T1497.001",
  "description": "The program looked for VM files or registry keys.",
  "evidence": "10:00:01.000000 RegOpenKey HKLM\SOFTWARE\VMware, Inc.\VMware Tools by sample.exe (PID 7000)",
  "confidence": "medium"
}

5.4 Self-Check – test_behavior_analyzer.py

Developed a small test that runs the analyzer on prepared events: an evasive sample, a clean Notepad-like run, a busy long-running program, and a sample still running when the capture stopped. All checks pass.

6. Testing and Results

The full chain (run_inside.bat → parse_logs.py → behavior_analyzer.py) was tested inside the virtual machine with harmless programs. A harmless program must produce no medium or high findings.

Program | Events kept / recorded | Findings | Correct
Notepad | 25 / 12,843 | None | Yes
Paint | 425 / 32,176 | None | Yes
WordPad (write.exe starts wordpad.exe) | 4,747 / 36,497 | None | Yes

The WordPad test also confirmed that child-process tracking works: write.exe only starts wordpad.exe and exits, and the filter correctly followed it to the child process.

Testing with Person 4's evasion simulators is still pending.

7. Limitations

- Sysmon and Procmon do not see every Windows function a program calls. A debugger check or a mouse-position check leaves no log entry, so those are caught by Person 3's static analysis instead.
- LONG_SLEEP cannot tell evasion apart from a program that simply waits for the user, so it is low confidence on its own. The detection engine can raise it when static analysis also finds sleep or timing functions.
- The limit of 20 events for LONG_SLEEP is our own choice and still needs tuning with the sleep simulator.
- Windows can reuse process IDs. For short analysis runs this is rare.
- Script samples (.bat, .py) run as cmd.exe or python.exe, so the name-based filter does not find them. This is not a problem for the compiled simulators.

8. Current Implementation Status

Component | Status
Sysmon installation and configuration | Completed and verified
Procmon capture in run_inside.bat | Completed and tested
Sysmon export in run_inside.bat | Completed and tested (encoding issue fixed)
Old-log cleanup before each run | Completed and tested
parse_logs.py (log collector) | Implemented and tested
Filtering to the sample and its child processes | Implemented and tested
behavior_analyzer.py | Implemented and tested
test_behavior_analyzer.py | All checks pass
Testing with harmless programs | Completed (Notepad, Paint, WordPad)
Testing with Person 4's evasion simulators | Pending
LONG_SLEEP threshold tuning | Pending
Clean snapshot including Sysmon | Coordination with Person 1

9. Conclusion

My contribution focused on the behavior monitoring part of SandScope. By installing and verifying Sysmon, adding Procmon and Sysmon capture to the execution script, and developing the log collector and behavior analyzer, I provided the component that shows what a sample actually does while it runs.

This is essential for detecting evasive malware, because such programs often reveal themselves through their checks before doing anything harmful: looking for virtual machine registry keys, waiting to outlast the analysis, or checking for signs of a real user. The resulting behavior_findings.json gives the detection engine evidence-backed indicators that complement the static and environment analysis.
