"""SandScope static analyzer (Person 3).

Inspects a Windows program WITHOUT running it and writes two files:
  static.json           the raw results (hashes, file info, strings, imports, YARA, capa)
  static_findings.json  the important findings, in the shared indicator format:
                        id, source, technique, description, evidence, confidence

Usage:
  python static_analyze.py <sample.exe> [output folder]
        [--rules <folder>] [--no-custom-rules] [--capa <path to capa.exe>]

Safety: this script only READS the file. It never starts the sample.
Because it parses hostile files, run it inside the analysis VM.

Confidence (same meaning for the whole team):
  low    = one weak signal (an import alone)
  medium = one specific signal (import + matching text, a YARA match, a capa match,
           or a specific VM file / driver / registry name found in the file)
  high is never set here: the engine sets it when static and behavior agree.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

MAX_READ_BYTES = 50 * 1024 * 1024   # strings are read from at most the first 50 MB

# --- The six indicators (ids, ATT&CK techniques and descriptions are fixed by the team) ----
INDICATORS = {
    "VM_REGISTRY_CHECK": ("T1497.001", "The program refers to virtual machine files, drivers or registry keys."),
    "VM_MAC_CHECK": ("T1497.001", "The program checks network card (MAC) addresses, which reveal VM vendors."),
    "DEBUGGER_CHECK": ("T1622", "The program contains functions that check whether a debugger is attached."),
    "LONG_SLEEP": ("T1497.003", "The program can read the clock, which is how some programs time a long sleep "
                                "to outlast the sandbox."),
    "HARDWARE_CHECK": ("T1497.001", "The program can read CPU, RAM or disk size, which small sandboxes give away."),
    "USER_ACTIVITY_CHECK": ("T1497.002", "The program can check for mouse movement or recently used files, "
                                         "as if checking that a real person is using the computer."),
}

# Imported functions (lowercase). An import alone is only LOW confidence.
# Sleep is NOT listed: MinGW's startup code imports it into every program.
IMPORT_RULES = {
    "DEBUGGER_CHECK": ["isdebuggerpresent", "checkremotedebuggerpresent", "ntsetinformationthread"],
    "LONG_SLEEP": ["gettickcount64"],
    "USER_ACTIVITY_CHECK": ["getcursorpos", "getlastinputinfo"],
    "HARDWARE_CHECK": ["getsysteminfo", "globalmemorystatusex", "getdiskfreespaceexa", "getdiskfreespaceexw"],
    "VM_MAC_CHECK": ["getadaptersinfo", "getadaptersaddresses"],
}

# Text found inside the file (all compared in lowercase).
VM_SPECIFIC = ["vboxmouse.sys", "vboxguest.sys", "vboxsf.sys", "vboxvideo.sys", "vmmouse.sys",
               "vmhgfs.sys", "virtualbox guest additions", "vbox__", "vmware tools", "vmtools", "sbiedll"]
VM_GENERIC = ["vbox", "virtualbox", "vmware", "qemu", "sandboxie"]
MAC_PREFIXES = ["08:00:27", "00:05:69", "00:0c:29", "00:1c:14", "00:50:56"]
MAC_PREFIXES += [p.replace(":", "-") for p in MAC_PREFIXES]
RECENT_WORDS = ["\\windows\\recent", "recentdocs"]

RANK = {"low": 1, "medium": 2}


# --- Reading the file (read-only) ---------------------------------------------------------
def file_hashes(path):
    sha, md5, size = hashlib.sha256(), hashlib.md5(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return {"size_bytes": size, "sha256": sha.hexdigest(), "md5": md5.hexdigest()}


def read_pe(path):
    """Return ({lowercase import name: dll}, file info). Never runs the file."""
    import pefile  # imported here so the rules can be tested without pefile

    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    ])
    imports = {}
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []):
            dll = entry.dll.decode("ascii", "replace") if entry.dll else "?"
            for imp in entry.imports:
                if imp.name:
                    imports[imp.name.decode("ascii", "replace").lower()] = dll
    stamp = pe.FILE_HEADER.TimeDateStamp
    try:
        compiled = datetime.fromtimestamp(stamp, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        compiled = None
    info = {"compile_time_utc": compiled, "compile_timestamp_raw": stamp,
            "number_of_sections": pe.FILE_HEADER.NumberOfSections,
            "machine": hex(pe.FILE_HEADER.Machine)}
    pe.close()
    return imports, info


def read_strings(path):
    """Set of lowercase text strings (4+ characters), normal and Windows (UTF-16) text."""
    data = Path(path).read_bytes()[:MAX_READ_BYTES]
    out = set()
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        out.add(m.group().decode("ascii").lower())
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        out.add(m.group().decode("utf-16le").lower())
    return out


# --- YARA (optional: needs yara-python) -----------------------------------------------------
YARA_NAME_HINTS = [  # used only when a rule has no `indicator` in its meta
    (("vm", "vbox", "virtualbox", "vmware", "qemu", "sandbox", "sbie"), "VM_REGISTRY_CHECK"),
    (("debug",), "DEBUGGER_CHECK"),
    (("sleep", "delay", "timing", "tick"), "LONG_SLEEP"),
    (("mac",), "VM_MAC_CHECK"),
]


# Community rules whose names the hints above do not catch (see selected_rules.md).
COMMUNITY_RULE_INDICATORS = {
    "Check_Dlls": "VM_REGISTRY_CHECK",
    "Check_DriveSize": "HARDWARE_CHECK",
    "Check_FindWindowA_iat": "DEBUGGER_CHECK",
    "anti_dbgtools": "DEBUGGER_CHECK",
}


def yara_indicator(rule_name, meta):
    if meta.get("indicator") in INDICATORS:
        return meta["indicator"]
    if rule_name in COMMUNITY_RULE_INDICATORS:
        return COMMUNITY_RULE_INDICATORS[rule_name]
    name = rule_name.lower()
    for hints, indicator in YARA_NAME_HINTS:
        if any(h in name for h in hints):
            return indicator
    return None


def run_yara(sample, rules_dir, use_custom):
    """Returns (matches, notes). Each match: {rule, set, indicator}. Bad rule files are
    skipped and reported in notes, they never stop the analysis."""
    try:
        import yara
    except ImportError:
        return [], ["YARA skipped: yara-python is not installed."]
    matches, notes = [], []
    sets = [("community", rules_dir / "community")]
    if use_custom:
        sets.append(("custom", rules_dir / "custom"))
    for set_name, folder in sets:
        files = sorted(list(folder.glob("*.yar")) + list(folder.glob("*.yara"))) if folder.is_dir() else []
        if not files:
            notes.append(f"YARA: no rule files in {folder}")
        for rule_file in files:
            try:
                compiled = yara.compile(filepath=str(rule_file))
                for m in compiled.match(filepath=str(sample), timeout=60):
                    matches.append({"rule": m.rule, "set": set_name, "file": rule_file.name,
                                    "indicator": yara_indicator(m.rule, m.meta)})
            except Exception as error:
                notes.append(f"YARA: skipped {rule_file.name}: {str(error)[:100]}")
    return matches, notes


# --- capa (optional: needs the capa program) ------------------------------------------------
# capa rules that fire on normal Windows programs (both matched Notepad in the VM on 17 Dec),
# so they say nothing about evasion. The imports they come from are still listed as low hints.
NOISY_CAPA_RULES = {"execute anti-debugging instructions", "check for time delay via gettickcount"}


def capa_indicator(rule_name, namespace):
    """Map a capa rule to one of our indicators (a first version: adjust after reading real output)."""
    if rule_name.lower() in NOISY_CAPA_RULES:
        return None
    text = f"{namespace} {rule_name}".lower()
    if "anti-debug" in text or "debugger" in text:
        return "DEBUGGER_CHECK"
    if "mac address" in text:
        return "VM_MAC_CHECK"
    if "user activity" in text or "mouse" in text or "cursor" in text:
        return "USER_ACTIVITY_CHECK"
    # Only anti-analysis rules count: plain "delay execution" just means Sleep, which never counts.
    if namespace.startswith("anti-analysis") and any(w in text for w in ("delay", "sleep", "tick", "timing")):
        return "LONG_SLEEP"
    if "anti-vm" in text or "virtual machine" in text or "vmware" in text or "virtualbox" in text:
        return "VM_REGISTRY_CHECK"
    return None


def run_capa(sample, capa_path):
    """Returns (hits, notes). Each hit: {rule, namespace, indicator}."""
    exe = capa_path or shutil.which("capa")
    if not exe:
        return [], ["capa skipped: capa program not found (use --capa <path>)."]
    try:
        done = subprocess.run([exe, "-j", str(sample)], capture_output=True, text=True, timeout=300)
        out = done.stdout
        result = json.loads(out[out.index("{"):])
    except Exception as error:
        return [], [f"capa skipped: could not run or read it ({str(error)[:100]})"]
    hits = []
    for rule_name, rule in result.get("rules", {}).items():
        namespace = (rule.get("meta") or {}).get("namespace", "") or ""
        hits.append({"rule": rule_name, "namespace": namespace,
                     "indicator": capa_indicator(rule_name, namespace)})
    return hits, []


# --- The rules (pure logic, easy to test) ---------------------------------------------------
def context(texts, word, width=30):
    """A short piece of the first text containing `word`, with the word in the middle."""
    for text in sorted(texts):
        i = text.find(word)
        if i >= 0:
            snippet = " ".join(text[max(0, i - width): i + len(word) + width].split())
            return f"'{word}' in \"...{snippet}...\""
    return word


def where_found(api, imports, strings):
    if api in imports:
        return f"{api} (import from {imports[api]})"
    if api in strings:
        return f"{api} (name appears as text in the file)"
    return None


def analyze(imports, strings, yara_matches=(), capa_hits=()):
    """Return the findings: one record per indicator id, with its highest confidence."""
    signals = {}  # id -> list of (confidence, evidence)

    def add(indicator, confidence, evidence):
        signals.setdefault(indicator, []).append((confidence, evidence))

    # 1. Imports (low on their own).
    for indicator, apis in IMPORT_RULES.items():
        hits = [h for h in (where_found(a, imports, strings) for a in apis) if h]
        if hits:
            add(indicator, "low", "Found: " + "; ".join(hits))

    # 2. Import + matching text -> medium.
    mac_text = [p for p in MAC_PREFIXES if any(p in s for s in strings)]
    if mac_text:
        if "VM_MAC_CHECK" in signals:
            add("VM_MAC_CHECK", "medium", f"GetAdaptersInfo-style import together with text "
                f"{', '.join(mac_text[:3])}")
        else:
            add("VM_MAC_CHECK", "low", "Text of a VM network card prefix: " + ", ".join(mac_text[:3]))
    recent_text = [w for w in RECENT_WORDS if any(w in s for s in strings)]
    if recent_text and "USER_ACTIVITY_CHECK" in signals:
        add("USER_ACTIVITY_CHECK", "medium", "Mouse/input import together with text "
            + context(strings, recent_text[0]))

    # 3. VM file, driver and registry names. Specific name -> medium, general word -> low.
    specific = [w for w in VM_SPECIFIC if any(w in s for s in strings)]
    generic = [w for w in VM_GENERIC if any(w in s for s in strings)]
    if specific:
        add("VM_REGISTRY_CHECK", "medium", "VM file/driver/registry names found: "
            + " | ".join(context(strings, w) for w in specific[:3]))
    elif generic:
        add("VM_REGISTRY_CHECK", "low", "VM-related words found: "
            + " | ".join(context(strings, w) for w in generic[:3]))

    # 4. YARA and capa matches -> medium.
    for m in yara_matches:
        if m.get("indicator"):
            add(m["indicator"], "medium", f"YARA rule {m['rule']} ({m['set']} rules)")
    for h in capa_hits:
        if h.get("indicator"):
            add(h["indicator"], "medium", f"capa rule: {h['rule']}")

    findings = []
    for indicator in INDICATORS:  # fixed, readable order
        if indicator not in signals:
            continue
        best = max(RANK[c] for c, _ in signals[indicator])
        confidence = "medium" if best == 2 else "low"
        ranked = sorted(signals[indicator], key=lambda s: -RANK[s[0]])
        evidence = " || ".join(dict.fromkeys(e for _, e in ranked))
        technique, description = INDICATORS[indicator]
        findings.append({"id": indicator, "source": "static", "technique": technique,
                         "description": description, "evidence": evidence, "confidence": confidence})
    return findings


def interesting_strings(strings, limit=100):
    """Strings worth showing in static.json: VM words, MAC prefixes, drive paths."""
    words = VM_SPECIFIC + VM_GENERIC + MAC_PREFIXES + RECENT_WORDS
    picked = sorted(s for s in strings if any(w in s for w in words) or re.match(r"^[a-z]:\\", s))
    return [s[:200] for s in picked[:limit]]


# --- Command line ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="SandScope static analyzer (reads a file, never runs it)")
    ap.add_argument("sample")
    ap.add_argument("out", nargs="?", default=".", help="output folder (default: current folder)")
    ap.add_argument("--rules", default=str(Path(__file__).parent / "rules"), help="folder with community/ and custom/")
    ap.add_argument("--no-custom-rules", action="store_true", help="use community YARA rules only")
    ap.add_argument("--capa", default=None, help="path to the capa program")
    args = ap.parse_args()

    sample, out = Path(args.sample), Path(args.out)
    if not sample.is_file():
        print(f"ERROR: file not found: {sample}")
        return 1
    try:
        imports, pe_info = read_pe(sample)
    except ImportError:
        print("ERROR: the pefile library is not installed in this Python.")
        return 1
    except Exception as error:
        print(f"ERROR: this does not look like a Windows program (PE file): {error}")
        return 1

    strings = read_strings(sample)
    yara_matches, yara_notes = run_yara(sample, Path(args.rules), not args.no_custom_rules)
    capa_hits, capa_notes = run_capa(sample, args.capa)
    findings = analyze(imports, strings, yara_matches, capa_hits)

    flagged = sorted(a for apis in IMPORT_RULES.values() for a in apis if a in imports)
    raw = {
        "file": {"name": sample.name, **file_hashes(sample), **pe_info},
        "imports_total": len(imports),
        "flagged_imports": [{"function": a, "dll": imports[a]} for a in flagged],
        "interesting_strings": interesting_strings(strings),
        "yara": {"custom_rules_on": not args.no_custom_rules, "matches": yara_matches, "notes": yara_notes},
        "capa": {"rules_matched": len(capa_hits), "matches": capa_hits, "notes": capa_notes},
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "static.json").write_text(json.dumps(raw, indent=2), encoding="utf-8")
    (out / "static_findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")

    print(f"Analyzed {sample.name}: SHA-256 {raw['file']['sha256']}")
    print(f"{len(imports)} imported functions, {len(strings)} text strings, "
          f"{len(yara_matches)} YARA matches, {len(capa_hits)} capa rules.")
    for note in yara_notes + capa_notes:
        print("Note:", note)
    for f in findings:
        print(f"[{f['confidence'].upper()}] {f['id']}: {f['evidence'][:300]}")
    print(f"Wrote static.json and {len(findings)} findings to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
