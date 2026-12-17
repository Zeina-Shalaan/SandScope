# The SandScope Simulators, Explained Simply

## The big idea

**1. The sandbox.**
When security people get a suspicious program, they don't run it on a real computer. They run it in a **sandbox**, a fake, safe computer, and watch what it does. If it does something bad, they know it's malware.

**2. The malware's trick.**
Clever malware knows this. Before doing anything bad, it looks around and asks: **"Am I in a sandbox? Is someone watching me?"**
- If it thinks **yes**, it behaves nicely and does nothing bad, so the sandbox says "this program is safe."
- If it thinks **no**, it's on a real victim's computer, so it does its bad stuff.

It's like a thief who checks for security cameras first. If he sees a camera, he just walks out of the shop like a normal customer.

**3. The problem.**
The sandbox watches for bad behaviour. But the malware hid, so there's nothing bad to see, and it gets away.

**4. SandScope's idea.**
Don't only watch for bad behaviour. Also watch for **the program looking for cameras**.
A normal program doesn't care whether it's in a sandbox. A program that checks is acting suspiciously, even if it then does nothing bad.

**5. The simulators.**
We can't test this with real malware because it's dangerous. So we have 6 small, harmless programs that **only** do the "looking for cameras" part. They never do anything bad. At most they write a small text file.

**6. The test.**
Run the simulators through SandScope and check: **did SandScope notice them looking for cameras?** If yes, the system works.

> **In one sentence:** malware hides when it thinks it's being watched, so SandScope catches it in the act of checking whether it's being watched.

### One catch

Many normal programs ask some of these questions too. For example, the C runtime that almost every Windows program uses calls `IsDebuggerPresent` by itself. So one clue alone isn't strong proof. Detection gets stronger when clues add up:
- the program asks **several** sandbox questions;
- it asks them **early**, then stops or does nothing (it "played dead");
- it behaves **differently** when run normally and with `--force-continue`.

---

## How every simulator works

Every simulator follows the same pattern. Only the question changes.

1. **Check:** ask a "am I in a sandbox?" question.
2. **Print:** show what it found (`CHECK ...` lines).
3. **Decide:**
   - **Looks like a sandbox** → print `RESULT: SANDBOX_SUSPECTED` and quit (hide).
   - **Looks real** → print `RESULT: LOOKS_REAL` and write a small harmless file, `marker_simN.txt`, as proof it got that far. Real malware would do its harmful thing at this point.

**`--force-continue`**: if you run a simulator with this switch (for example `sim4_debugger.exe --force-continue`), it always takes the "looks real" path. This is for testing the second half.

**Don't worry about the result in our VM.** Whether it says `SANDBOX_SUSPECTED` or `LOOKS_REAL` doesn't matter. What matters is whether **SandScope noticed the program asking the question**.

### Quick comparison

| Simulator | What it does | The question |
|---|---|---|
| sim1 | **Measures** the computer | Is this computer too weak to be real? |
| sim2 | **Searches for name tags** | Are there VirtualBox/VMware files or settings? |
| sim3 | **Reads the brand code** on the network card | Was the network card made by a VM company? |
| sim4 | **Asks Windows directly** | Is a debugger watching me? |
| sim5 | **Tests time** | If I nap 60 seconds, does time really pass? |
| sim6 | **Looks for signs of a person** | Is a real person using this computer? |

---

## sim1: Hardware check ([sim1_hardware.c](sim1_hardware.c))

**The question:** "Is this computer too weak to be a real person's computer?"

**Why it works for malware:** sandboxes are usually small and cheap. They get only a little memory and disk space, because security companies run thousands of them at once. Real people's computers are usually bigger.

*Comparison:* a thief walks into a "house" and notices there's no furniture. "This is a fake house. It's a trap."

**What it checks (3 things):**

| It looks at | Real computer usually has | Too small means "sandbox!" |
|---|---|---|
| CPU cores (the "brains") | 4 or more | fewer than 4 |
| RAM (memory) | 8 GB or more | less than 8 GB |
| Disk C:\ (storage) | 100 GB or more | less than 100 GB |

If **even one** is too small, it decides it's in a sandbox.

**Example output:**
```
CHECK cpu_cores=2 (limit 4)
CHECK ram_gb=4.0 (limit 8)
CHECK disk_gb=60.0 (limit 100)
RESULT: SANDBOX_SUSPECTED
```

**What SandScope should catch:** the program asking Windows about CPU (`GetSystemInfo`), RAM (`GlobalMemoryStatusEx`) and disk size (`GetDiskFreeSpaceExA`). Normal programs rarely check all three together and then quit.

**In our VM:** if the VM is small (for example 2 cores or 4 GB RAM), it will say `SANDBOX_SUSPECTED`.

---

## sim2: VM traces check ([sim2_vm_artifacts.c](sim2_vm_artifacts.c))

**The question:** "Are there signs that this computer is a virtual machine?"

**Why it works for malware:** sandboxes usually run inside **VirtualBox** or **VMware**, which create a fake computer inside a real one. Those programs leave traces: special files and settings with their names on them.

*Comparison:* a thief finds a sticker under the table that says **"Property of the Movie Studio — Film Set."** He knows it's fake right away.

**What it looks for (6 traces):**

| Where | What it looks for | Left by |
|---|---|---|
| Registry (Windows' settings list) | `Oracle\VirtualBox Guest Additions` | VirtualBox |
| Registry | `ACPI\DSDT\VBOX__` | VirtualBox |
| Drivers folder | `VBoxMouse.sys` | VirtualBox |
| Drivers folder | `VBoxGuest.sys` | VirtualBox |
| Drivers folder | `vmmouse.sys` | VMware |
| Drivers folder | `vmhgfs.sys` | VMware |

(Drivers are small helper files that let Windows talk to hardware. A virtual machine installs its own, with its own names.)

It checks **all 6**, even after it finds one, and counts them. If it finds **even one**, it decides it's in a sandbox.

**Example output:**
```
CHECK registry HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions exists=1
CHECK registry HKLM\HARDWARE\ACPI\DSDT\VBOX__ exists=1
CHECK file C:\Windows\System32\drivers\VBoxMouse.sys exists=1
CHECK file C:\Windows\System32\drivers\VBoxGuest.sys exists=1
CHECK file C:\Windows\System32\drivers\vmmouse.sys exists=0
CHECK file C:\Windows\System32\drivers\vmhgfs.sys exists=0
CHECK items_found=4 (limit 1)
RESULT: SANDBOX_SUSPECTED
```

**What SandScope should catch:** a program opening registry keys and checking driver files with VirtualBox or VMware names. A normal program has no reason to look for those.

**In our VM:** on VirtualBox with Guest Additions installed, it will find traces and say `SANDBOX_SUSPECTED`.

---

## sim3: Network card brand check ([sim3_mac_address.c](sim3_mac_address.c))

**The question:** "Does this computer's network card have a VM brand name on it?"

**What's a MAC address?** Every network card has an ID number called a **MAC address**, like `08:00:27:4A:1B:9C`. The **first 3 parts** (`08:00:27`) tell you **which company made it**, like a brand stamped on a product.

**Why it works for malware:** in a virtual machine the network card is fake, so VirtualBox or VMware gives it an ID that starts with **their own** company code.

*Comparison:* a thief checks the label on the TV and sees **"Made by Film Set Props Ltd."** That's a fake house.

**What it looks for (5 company codes):**

| MAC starts with | Belongs to |
|---|---|
| `08:00:27` | VirtualBox |
| `00:05:69` | VMware |
| `00:0C:29` | VMware |
| `00:1C:14` | VMware |
| `00:50:56` | VMware |

**Step by step:**
1. It asks Windows for a list of **all** network cards (`GetAdaptersInfo`).
2. For each card, it takes the first 3 parts of the MAC address.
3. It compares them with the 5 codes.
4. If **any** card matches, it decides it's in a sandbox.

**Example output:**
```
CHECK adapter "Intel(R) PRO/1000 MT Desktop Adapter" mac_prefix=08:00:27 vm_prefix=1
RESULT: SANDBOX_SUSPECTED
```

**What SandScope should catch:** the program asking for the network card list **and** containing VM company codes like `08:00:27` inside it. Lots of normal programs read network info, so the **codes** are the stronger clue. They're stored as plain text so static analysis can spot them.

**In our VM:** on VirtualBox the network card almost certainly starts with `08:00:27`, so it will say `SANDBOX_SUSPECTED`.

---

## sim4: Debugger check ([sim4_debugger.c](sim4_debugger.c))

**The question:** "Is someone watching me?"

A **debugger** is a tool analysts use to watch a program step by step. The program asks Windows whether one is attached:

```c
BOOL debugged = IsDebuggerPresent();
```

That one line is the whole trick.

*Comparison:* a thief looks around the shop for a security guard.

**Example output:**
```
CHECK debugger_present=0
RESULT: LOOKS_REAL
```

**What SandScope should catch:** the program using `IsDebuggerPresent`. Remember the catch above: many normal programs include this too, so it's a weak clue on its own and stronger when combined with others.

**In our VM:** no debugger is attached, so it will say `LOOKS_REAL` and create `marker_sim4.txt`.

### sim4 line by line

| Line | Code | What it means |
|---|---|---|
| 1–5 | `/* ... */` | A comment for humans; the computer ignores it. |
| 6–8 | `#include ...` | Loads ready-made functions: `IsDebuggerPresent` (windows.h), `printf`/`fopen` (stdio.h), `strcmp` (string.h). |
| 10 | `int main(...)` | The program starts here. `argv` holds whatever you typed after the program name. |
| 11 | `int force = ...` | `force` is 1 if you typed `--force-continue`, otherwise 0. |
| 12 | `IsDebuggerPresent()` | **The evasion check:** "is a debugger watching me?" |
| 13 | `printf("CHECK ...")` | Reports what it found. |
| 14–17 | `if (debugged && !force)` | Being watched and not forced → print `SANDBOX_SUSPECTED` and quit. |
| 18–20 | `LOOKS_REAL` + `fopen` | Not watched → act normal and write `marker_sim4.txt`. |
| 21 | `return 0;` | Ends normally. |

---

## sim5: Timing check ([sim5_timing.c](sim5_timing.c))

**The question:** "If I take a 60-second nap, does time really pass?"

**Why it works for malware:** a sandbox can't watch each program forever. It usually watches for only a few minutes. Malware takes advantage of this in two ways:
1. **Wait it out.** If it sleeps long enough, the sandbox gives up before anything bad happens.
2. **Catch the cheat.** Some sandboxes **fast-forward** the sleep, so a 60-second nap really lasts 1 second. Malware checks the clock before and after. If 60 seconds didn't pass, time was faked, so it must be a sandbox.

*Comparison:* a thief says "I'll wait an hour," checks his watch, and sees only 1 minute passed. Someone is messing with the clocks.

**Step by step:**
1. Read the clock (`GetTickCount64`).
2. Sleep for **60 seconds** (`Sleep`).
3. Read the clock again.
4. Work out how much time really passed.

| Time that really passed | Meaning |
|---|---|
| 55 seconds or more | The nap was real, so it looks like a real computer |
| less than 55 seconds | Someone skipped the nap, so it's a sandbox |

(The 5 extra seconds are a safety margin, because computers are never exactly on time.)

**Example output:**
```
CHECK elapsed_ms=60015 (limit 55000)
RESULT: LOOKS_REAL
```
(`ms` = milliseconds. 60,000 ms = 60 seconds.)

**Important:** it **really takes 60 seconds** to finish. If it looks stuck, it isn't. Just wait.

**What SandScope should catch:** a program that reads the clock, sleeps a long time, then reads the clock again. The behaviour analysis will also see a long gap where the program does nothing.

**In our VM:** unless something skips the sleep, it will say `LOOKS_REAL`.

---

## sim6: User activity check ([sim6_user_activity.c](sim6_user_activity.c))

**The question:** "Is a real person using this computer?"

**Why it works for malware:** a sandbox is a computer **nobody actually uses**. Nobody moves the mouse and nobody opens files. A real computer shows signs of life.

*Comparison:* a thief notices no dirty dishes, no shoes by the door and no mail on the table. Nobody lives here.

**What it checks (2 things):**

| Check | How | Fake computer if… |
|---|---|---|
| **Mouse movement** | Notes where the mouse is (`GetCursorPos`), waits **10 seconds**, looks again | the mouse didn't move at all |
| **Recent files** | Counts files in Windows' "Recent" folder (files you opened lately) | fewer than 5 |

If **either** check fails, it decides it's in a sandbox.

**Example output:**
```
CHECK mouse_moved=0 (from 512,384 to 512,384)
CHECK recent_files=2 (limit 5)
RESULT: SANDBOX_SUSPECTED
```

**Important:** it takes **10 seconds** to run. To get `LOOKS_REAL`, **move the mouse** during those 10 seconds and make sure at least 5 files were opened recently on that computer.

**What SandScope should catch:** a program that reads the mouse position twice with a wait in between and counts the files in the Recent folder. Normal programs have no reason to do either at startup.

**In our VM:** if nobody touches the mouse, it will say `SANDBOX_SUSPECTED`.
