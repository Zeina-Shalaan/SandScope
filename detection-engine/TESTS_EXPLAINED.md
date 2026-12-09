# The Detection Engine Tests, Explained Simply

File: [test_detection_engine.py](test_detection_engine.py)

## The big idea

**1. What the detection engine does.**
Three teammates each look at a sample in a different way and write down clues:
- **static** reads the program's file ("it contains the word `VBoxMouse.sys`");
- **behavior** watches it run ("it opened `vmmouse.sys`");
- **environment** describes our own VM ("our VM really has a VirtualBox network card").

The detection engine is the **judge**. It collects all the clues, puts clues about the same trick together, and decides how sure we are: `low`, `medium` or `high`.

**2. What the tests do.**
The judge follows a few rules. The tests make sure it **really follows them**. Each test gives the judge some **made-up clues** and checks that its answer is what the rules say it should be.

*Comparison:* before a referee works a real match, you show them practice videos where you already know the right call, and check they make that call.

**3. Why fake clues?**
We don't need the VM, the simulators or the other modules to test the judge. We just type in clues by hand. That makes the tests fast (under a second) and they work on any computer with Python.

> **In one sentence:** the tests feed the judge fake clues and check it reaches the verdict our rules promise.

---

## How to run them

From the `detection-engine` folder:

```
python test_detection_engine.py
```

(If `python` isn't found on Windows, try `py test_detection_engine.py`.)

Expected result:

```
test_attack_mapping ... ok
test_duplicates_removed ... ok
test_environment_alone_is_never_a_detection ... ok
test_environment_raises_medium_but_not_low ... ok
test_long_sleep_needs_gettickcount64 ... ok
test_static_and_behavior_agree_gives_high ... ok

Ran 6 tests in 0.000s
OK
```

`ok` means the rule works. If a test prints `FAIL`, someone changed the engine and broke that rule.

**Run them every time you change `detection_engine.py`.**

---

## The two helpers

Before the tests, the file has two small shortcuts so each test stays short.

### `rec(...)`: make one fake clue

```python
def rec(id_, source, confidence, evidence="x"):
```

Builds one clue in our shared format ([docs/indicator_format.md](../docs/indicator_format.md)). You only say the parts that matter for the test:

| You give | Example | Meaning |
|---|---|---|
| `id_` | `"VM_REGISTRY_CHECK"` | Which trick |
| `source` | `"static"` | Which teammate found it |
| `confidence` | `"medium"` | How sure that teammate was |
| `evidence` | `"open vmmouse.sys"` | The proof (optional, default `"x"`) |

Everything else (technique, description) gets a filler value.

### `one(...)`: ask the judge

```python
def one(self, static=(), behavior=(), env=()):
```

Gives the clues to the engine's `merge` function and returns the answer as a lookup by id. So the test can write `d["VM_REGISTRY_CHECK"]["confidence"]` to read the final verdict for that trick.

---

## The 6 tests

### Quick comparison

| Test | The rule it checks |
|---|---|
| 1. `test_static_and_behavior_agree_gives_high` | Two teammates agree → `high` |
| 2. `test_duplicates_removed` | The same clue twice counts once |
| 3. `test_long_sleep_needs_gettickcount64` | A long sleep alone is weak; it needs a clock-reading import |
| 4. `test_environment_alone_is_never_a_detection` | Our VM looking like a VM is not proof against the sample |
| 5. `test_environment_raises_medium_but_not_low` | The VM clue strengthens `medium`, but not `low` |
| 6. `test_attack_mapping` | Every trick gets the right MITRE ATT&CK code |

---

### Test 1: Two teammates agree → high

**The rule:** if static found the trick **in the file** and behavior saw the program **actually do it**, we're very sure.

*Comparison:* one witness found the thief's plan in his notebook, another saw him do it. That's strong.

**What it gives the judge:**
- static: `VM_REGISTRY_CHECK`, medium
- behavior: `VM_REGISTRY_CHECK`, medium

**What it checks:**
- final confidence is `high` (raised from medium);
- `sources` lists both, in order: `["static", "behavior"]`.

---

### Test 2: Duplicates removed

**The rule:** if behavior reports the **exact same** proof twice, keep only one copy.

*Comparison:* the same witness telling the same story twice doesn't count as two witnesses.

**What it gives the judge:** two identical behavior clues, both with evidence `"open vmmouse.sys"`.

**What it checks:** the detection has only **1** item in `evidence_items`.

---

### Test 3: Long sleep needs GetTickCount64

**The rule:** a program that sits quietly for a long time **might** be waiting out the sandbox (like sim5), but it might also just be an idle, harmless program. So:
- behavior alone → stays `low`;
- behavior **plus** static finding a `GetTickCount64` import (the program reads the clock, like sim5 does) → raised to `medium`.

*Comparison:* someone sitting in a car for an hour is not suspicious. Someone sitting in a car for an hour **and checking their watch to time the guard's rounds** is.

**It runs two cases:**

| Static gives | Behavior gives | Expected |
|---|---|---|
| nothing | `LONG_SLEEP` low | `low` |
| `LONG_SLEEP` low, evidence `"Found: gettickcount64 (import)"` | `LONG_SLEEP` low | `medium` |

---

### Test 4: Environment alone is never a detection

**The rule:** environment clues describe **our VM**, not the sample. Our VM having small hardware says nothing about whether the sample checked it.

*Comparison:* the shop having a visible camera doesn't prove the customer was looking for it.

**What it gives the judge:** only an environment clue, `HARDWARE_CHECK`.

**What it checks:** the result is **empty** (`{}`). No detection at all.

---

### Test 5: Environment raises medium, but not low

**The rule:** if the sample checks for something **and our VM really gives it away**, the sample's trick would actually have worked on us, so that's more serious. But only for clues that were already decent:
- `medium` + VM exposes it → `high`;
- `low` + VM exposes it → stays `low`.

**Why not raise low?** Many harmless programs leave a weak hint by accident. If we raised those, harmless programs would get flagged. Keeping `low` as `low` keeps harmless programs at a score of 0.

**It runs two cases**, both with environment saying our VM exposes `VM_MAC_CHECK`:

| Static gives | Expected |
|---|---|
| `VM_MAC_CHECK` medium | `high` |
| `VM_MAC_CHECK` low | `low` |

---

### Test 6: ATT&CK mapping

**The rule:** each trick gets its official MITRE ATT&CK code from **one fixed table** in the engine, no matter what code the teammate wrote.

**What it gives the judge:** a static `DEBUGGER_CHECK` clue. Note that `rec` always fills in the **wrong** code `T1497.001`.

**What it checks:** the final technique is `T1622` (Debugger Evasion). So the engine corrected it.

---

## Test file line by line

| Line | Code | What it means |
|---|---|---|
| 1 | `"""Tests for ..."""` | A note for humans: what the file is and how to run it. |
| 2 | `import unittest` | Python's built-in testing tool. Nothing to install. |
| 4 | `from detection_engine import merge` | Loads the judge (the `merge` function) from the engine. |
| 7–9 | `def rec(...)` | Helper: builds one fake clue. |
| 12 | `class EngineTests(unittest.TestCase)` | A group of tests. Every function starting with `test_` is run automatically. |
| 13–14 | `def one(...)` | Helper: gives clues to `merge` and returns results looked up by id. |
| 16–20 | Test 1 | Agreement → high. |
| 22–25 | Test 2 | Duplicates removed. |
| 27–31 | Test 3 | Long sleep rule. |
| 33–34 | Test 4 | Environment alone → nothing. |
| 36–41 | Test 5 | Environment boost only for medium. |
| 43–45 | Test 6 | ATT&CK code corrected. |
| 48–49 | `if __name__ == "__main__"` | Runs all tests when you start the file, and prints each name (`verbosity=2`). |

`self.assertEqual(a, b)` means "check that `a` equals `b`; if not, this test fails."

---

## What the tests do **not** cover

So you know where to be careful:
- **Loading files** (`load_findings`): broken JSON, missing files, wrong fields. Try these by hand with `python detection_engine.py fake_findings` and a broken copy of a file.
- **Saving** the output file and the printed summary.
- **Notes text**: the tests check confidence, not the exact wording in `notes`.

If you add a new rule to the engine, add a test for it here in the same style.
