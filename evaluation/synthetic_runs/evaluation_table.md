# SandScope evaluation results

Detected = medium or high confidence. 'Existing' = community YARA and capa rules only; 'ours' = existing plus our custom rules.

## Techniques

| Technique | Performed by | Detected by existing rules? | Detected by ours? |
|---|---|---|---|
| VM_REGISTRY_CHECK | sim2, pafish, al-khaser | 1/1 (100%): sim2 | 1/1 (100%): sim2 |
| LONG_SLEEP | sim5, pafish, al-khaser | 0/0 (n/a) | 1/1 (100%): sim5 |
| VM_MAC_CHECK | sim3, pafish, al-khaser | 0/0 (n/a) | 0/0 (n/a) |
| DEBUGGER_CHECK | sim4, pafish, al-khaser | 0/0 (n/a) | 0/1 (0%) |
| USER_ACTIVITY_CHECK | sim6, pafish, al-khaser | 0/0 (n/a) | 0/0 (n/a) |
| HARDWARE_CHECK | sim1, pafish, al-khaser | 0/0 (n/a) | 0/0 (n/a) |

Overall detection rate: existing 100% (1/1), ours 67% (2/3).

## Per program (existing rules)

| Program | Kind | Score | Expected | Detected | Missed | Low hints |
|---|---|---|---|---|---|---|
| sim1 | simulator | not run | | | | |
| sim2 | simulator | 25 (Low) | VM_REGISTRY_CHECK | VM_REGISTRY_CHECK | - | - |
| sim3 | simulator | not run | | | | |
| sim4 | simulator | not run | | | | |
| sim5 | simulator | not run | | | | |
| sim6 | simulator | not run | | | | |
| pafish | third_party | not run | | | | |
| al-khaser | third_party | not run | | | | |
| notepad | harmless | not run | | | | |
| calc | harmless | not run | | | | |
| mspaint | harmless | not run | | | | |
| wordpad | harmless | not run | | | | |
| charmap | harmless | not run | | | | |
| whoami | harmless | not run | | | | |
| hostname | harmless | not run | | | | |
| tasklist | harmless | not run | | | | |
| ipconfig | harmless | not run | | | | |
| systeminfo | harmless | not run | | | | |
| 7zip | harmless | not run | | | | |
| sumatrapdf | harmless | not run | | | | |

False positives: 0 of 0 harmless programs scored above 0.
Missed techniques: none.
Not run yet: sim1, sim3, sim4, sim5, sim6, pafish, al-khaser, notepad, calc, mspaint, wordpad, charmap, whoami, hostname, tasklist, ipconfig, systeminfo, 7zip, sumatrapdf.

## Per program (ours rules)

| Program | Kind | Score | Expected | Detected | Missed | Low hints |
|---|---|---|---|---|---|---|
| sim1 | simulator | not run | | | | |
| sim2 | simulator | 25 (Low) | VM_REGISTRY_CHECK | VM_REGISTRY_CHECK | - | - |
| sim3 | simulator | not run | | | | |
| sim4 | simulator | 0 (Low) | DEBUGGER_CHECK | - | DEBUGGER_CHECK | DEBUGGER_CHECK |
| sim5 | simulator | 15 (Low) | LONG_SLEEP | LONG_SLEEP | - | - |
| sim6 | simulator | not run | | | | |
| pafish | third_party | not run | | | | |
| al-khaser | third_party | not run | | | | |
| notepad | harmless | 0 (Low) | - | - | - | DEBUGGER_CHECK, USER_ACTIVITY_CHECK |
| calc | harmless | not run | | | | |
| mspaint | harmless | not run | | | | |
| wordpad | harmless | not run | | | | |
| charmap | harmless | not run | | | | |
| whoami | harmless | not run | | | | |
| hostname | harmless | not run | | | | |
| tasklist | harmless | not run | | | | |
| ipconfig | harmless | not run | | | | |
| systeminfo | harmless | 10 (Low) | - | HARDWARE_CHECK | - | - |
| 7zip | harmless | not run | | | | |
| sumatrapdf | harmless | not run | | | | |

False positives: 1 of 2 harmless programs scored above 0: systeminfo (10, HARDWARE_CHECK)
Missed techniques: sim4: DEBUGGER_CHECK.
Not run yet: sim1, sim3, sim6, pafish, al-khaser, calc, mspaint, wordpad, charmap, whoami, hostname, tasklist, ipconfig, 7zip, sumatrapdf.

Honesty note: the 6 simulators are our own programs, so they show the pipeline works; Pafish (and Al-Khaser) are the only independent tests.
