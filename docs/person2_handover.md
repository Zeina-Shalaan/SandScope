1. Install Sysmon inside the VM
2. Basically Sysmon is a Windows tool that writes a log entry every time something important happens (a program starts, a file is created, a registry key changes, a network connection is made)

* Sysmon and Procmon were already copied into the VM by Person 1 (C:\SandScope\tools\)
* Downloaded the SwiftOnSecurity sysmon-config file (sysmonconfig-export.xml) and put it in C:\SandScope\tools\sysmon\
* Installed from an administrator command prompt: sysmon64 -accepteula -i sysmonconfig-export.xml
* Checked the service is running: sc query Sysmon64 → RUNNING
* The log is in Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational

3. Check that Sysmon is logging

* Event Viewer first only showed events 11 and 12 (Windows background noise)
* Used wevtutil to ask for Event ID 1 (process created) directly
* Opened Notepad → Sysmon logged it as Event ID 1 → working
* Notepad is just a harmless test program we know should be logged

Event IDs we use:

* 1: process created
* 3: network connection
* 5: process ended
* 11: file created
* 12 and 13: registry key or value created or changed
* 22: DNS query

4. Add Procmon to run_inside.bat

* Sysmon does NOT log reads (opening or checking a registry key or file). Procmon does
* VM checks are mostly reads ("does this VMware key exist?"), so we need Procmon
* run_inside.bat now: starts Procmon → waits until it is recording → runs the sample → stops Procmon → converts the recording to trace.csv
* trace.csv columns: Time of Day, Process Name, PID, Operation, Path, Result, Detail

5. Add the Sysmon export to run_inside.bat

* Before the run: clear the Sysmon log so the file only has this run's events
* After the run: export the log to sysmon.xml
* Problem: the first export gave "Encoding error" because of the ® symbol in "Microsoft® Windows®"
* Fix: export as UTF-16 (/uni:true) and add a root element (/e:Events)

6. Write parse_logs.py (log collector)

* Reads trace.csv and sysmon.xml and writes one combined events.json
* Keeps only useful operations (registry, files, processes, network), drops noise like thread events
* Procmon uses local time and Sysmon uses UTC → converts Sysmon to local time so both are on one clock

7. Filter to the sample only

* Windows and VMware Tools (vmtoolsd.exe) touch VMware paths all the time. Without a filter even Notepad would be flagged
* Finds the sample's process, then follows every child process it starts
* Keeps only those processes' events in events.json (everything goes to events_all.json)
* Notepad: kept 25 of 12,843 events

8. Write behavior_analyzer.py

* Reads events.json and writes behavior_findings.json in the shared indicator format
* Flags 3 patterns:

1. VM_REGISTRY_CHECK (medium): the sample touches a path with VBox, VirtualBox, vmmouse, vmhgfs, VMware or vmtools
2. LONG_SLEEP (low): the sample stays alive 45 s or more but does almost nothing after its first 5 s
3. USER_ACTIVITY_CHECK (low): the sample looks at the Recent files folder or the RecentDocs key

* test_behavior_analyzer.py checks it with fake events → all checks pass

9. Testing with harmless programs (must have no medium or high findings)

* Notepad: 25 of 12,843 events kept → 0 findings
* Paint: 425 of 32,176 events kept → 0 findings
* WordPad: 4,747 of 36,497 events kept → 0 findings
* Problem: the first WordPad run reused Paint's old trace.csv (same 32,160 event count) and looked clean by mistake
* Fix: run_inside.bat now deletes the old log files before every run



CODE STUFF :
What these imports do (parse_logs.py and behavior_analyzer.py):

* csv: reads Procmon's trace.csv
* json: reads events.json and saves our results as JSON
* sys: reads the folder and sample path given on the command line
* xml.etree.ElementTree: reads Sysmon's sysmon.xml
* datetime: converts the times so Procmon and Sysmon use the same clock
* pathlib (Path): works with file paths and program names

Main functions:

1. parse_procmon: reads trace.csv and turns each useful row into an event
2. parse_sysmon: reads sysmon.xml and turns each useful Sysmon event into an event
3. sample_pids: finds the sample's process ID and the IDs of every process it started
4. path_matches: finds events whose path contains certain words (VMware, Recent...)
5. long_sleep: checks if the sample stayed alive long while doing almost nothing
6. analyze: runs all 3 checks and builds the findings list

How to run (Administrator command prompt in the VM):

* "C:\SandScope\run_inside.bat" <sample path> C:\SandScope\out
* python C:\SandScope\parse_logs.py C:\SandScope\out <sample path>
* python C:\SandScope\behavior_analyzer.py C:\SandScope\out <sample path>

Sysmon and Procmon do not see every Windows function a program calls. A debugger check or a mouse check leaves no log entry, so those are caught by Person 3's static analysis instead.

SandScope – Person 2 Handover (Dynamic Analysis & Behavior Detection)
I've completed the behavior monitoring part of SandScope: Sysmon is installed and verified in the VM, Procmon and Sysmon capture are added to run_inside.bat, and the log parser and behavior analyzer are written and tested.
What's prepared:

* Sysmon installed with the SwiftOnSecurity configuration and verified (Event ID 1 logged).
* run_inside.bat: deletes old logs, clears the Sysmon log, records with Procmon, exports trace.csv and sysmon.xml.
* parse_logs.py: combines both logs into events.json and keeps only the sample and its child processes.
* behavior_analyzer.py: writes behavior_findings.json in the shared indicator format (VM_REGISTRY_CHECK, LONG_SLEEP, USER_ACTIVITY_CHECK).
* test_behavior_analyzer.py: self-check for the analyzer.
* Tested on Notepad, Paint and WordPad: 0 findings for all three.

GitHub:
The scripts are in the guest-files folder. The report draft is in docs/person2_behavior_monitoring.md.
For Person 1:
I changed run_inside.bat (Procmon and Sysmon lines). The clean snapshot needs to include Sysmon, so please take or update the snapshot after Sysmon is installed.
For Person 4:
Run your simulators with the 3 commands above. behavior_findings.json is in C:\SandScope\out after each run.
Still pending:

* Running Person 4's evasion simulators and filling in the results table.
* Tuning the LONG_SLEEP limit (currently 20 events) with the sleep simulator.
* Script samples (.bat, .py) are not matched by the filter because they run as cmd.exe / python.exe. Fine for the C simulators.
