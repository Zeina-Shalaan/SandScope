"""Tests for static_analyze.py. Run with:  python test_static_analyze.py   (pytest also works).
They use made-up import/text lists that match the simulator table in Part 7B of the team guide,
so no real program is read."""
import json
import tempfile
from pathlib import Path

import static_analyze as sa

FIELDS = {"id", "source", "technique", "description", "evidence", "confidence"}
K = "KERNEL32.dll"


def by_id(findings):
    return {f["id"]: f for f in findings}


# --- the six simulators (answer key, guide pages 23-25) ---
def test_sim1_hardware():
    f = by_id(sa.analyze({"getsysteminfo": K, "globalmemorystatusex": K, "getdiskfreespaceexa": K}, set()))
    assert set(f) == {"HARDWARE_CHECK"} and f["HARDWARE_CHECK"]["confidence"] == "low"


def test_sim2_vm_artifacts():
    strings = {"c:\\windows\\system32\\drivers\\vboxmouse.sys", "software\\oracle\\virtualbox guest additions"}
    f = by_id(sa.analyze({}, strings))
    assert set(f) == {"VM_REGISTRY_CHECK"} and f["VM_REGISTRY_CHECK"]["confidence"] == "medium"


def test_sim3_mac_import_plus_text_is_medium():
    f = by_id(sa.analyze({"getadaptersinfo": "IPHLPAPI.DLL"}, {"08:00:27"}))
    assert set(f) == {"VM_MAC_CHECK"} and f["VM_MAC_CHECK"]["confidence"] == "medium"


def test_sim3_mac_import_alone_is_low():
    assert by_id(sa.analyze({"getadaptersinfo": "IPHLPAPI.DLL"}, set()))["VM_MAC_CHECK"]["confidence"] == "low"


def test_sim4_debugger_is_low_and_reported():
    f = by_id(sa.analyze({"isdebuggerpresent": K}, set()))
    assert set(f) == {"DEBUGGER_CHECK"} and f["DEBUGGER_CHECK"]["confidence"] == "low"


def test_sim5_timing_uses_gettickcount64_and_never_sleep():
    assert sa.analyze({"sleep": K}, set()) == []
    f = by_id(sa.analyze({"sleep": K, "gettickcount64": K}, set()))
    assert set(f) == {"LONG_SLEEP"} and f["LONG_SLEEP"]["confidence"] == "low"


def test_sim6_user_activity_import_is_low():
    f = by_id(sa.analyze({"getcursorpos": "USER32.dll"}, set()))
    assert set(f) == {"USER_ACTIVITY_CHECK"} and f["USER_ACTIVITY_CHECK"]["confidence"] == "low"


def test_user_activity_import_plus_recent_text_is_medium():
    f = by_id(sa.analyze({"getcursorpos": "USER32.dll"}, {"%appdata%\\microsoft\\windows\\recent"}))
    assert f["USER_ACTIVITY_CHECK"]["confidence"] == "medium"


# --- harmless programs and format ---
def test_program_with_no_signs_has_no_findings():
    assert sa.analyze({"createfilew": K, "messageboxw": "USER32.dll"}, {"hello world"}) == []


def test_only_generic_vm_word_is_low():
    f = by_id(sa.analyze({}, {"this tool supports vmware and virtualbox"}))
    assert f["VM_REGISTRY_CHECK"]["confidence"] == "low"


def test_findings_use_shared_format_and_the_six_ids():
    f = sa.analyze({"isdebuggerpresent": K, "getcursorpos": K, "gettickcount64": K, "getsysteminfo": K,
                    "getadaptersinfo": K}, {"08:00:27", "vboxguest.sys"})
    assert len(f) == 6 and {x["id"] for x in f} == set(sa.INDICATORS)
    for item in f:
        assert set(item) == FIELDS and item["source"] == "static"
        assert item["confidence"] in {"low", "medium"}


def test_one_record_per_indicator_with_evidence_combined():
    matches = [{"rule": "R1", "set": "custom", "indicator": "VM_REGISTRY_CHECK"},
               {"rule": "R2", "set": "community", "indicator": "VM_REGISTRY_CHECK"}]
    f = sa.analyze({}, {"vmware tools"}, yara_matches=matches)
    assert len(f) == 1 and "R1" in f[0]["evidence"] and "R2" in f[0]["evidence"]


# --- YARA and capa mapping ---
def test_yara_match_gives_medium():
    f = by_id(sa.analyze({}, set(), yara_matches=[{"rule": "X", "set": "custom", "indicator": "DEBUGGER_CHECK"}]))
    assert f["DEBUGGER_CHECK"]["confidence"] == "medium"


def test_yara_match_without_indicator_is_ignored():
    assert sa.analyze({}, set(), yara_matches=[{"rule": "X", "set": "community", "indicator": None}]) == []


def test_yara_indicator_from_meta_and_name():
    assert sa.yara_indicator("Anything", {"indicator": "VM_MAC_CHECK"}) == "VM_MAC_CHECK"
    assert sa.yara_indicator("vmware_detection", {}) == "VM_REGISTRY_CHECK"
    assert sa.yara_indicator("antidebug_ntglobalflag", {}) == "DEBUGGER_CHECK"
    assert sa.yara_indicator("random_rule", {}) is None


def test_capa_ignores_rules_that_fire_on_notepad():
    # Real Notepad run in the VM: these two capa rules alone made it a Medium DEBUGGER_CHECK.
    ns = "anti-analysis/anti-debugging/debugger-detection"
    assert sa.capa_indicator("execute anti-debugging instructions", ns) is None
    assert sa.capa_indicator("check for time delay via GetTickCount", ns) is None
    hits = [{"rule": r, "namespace": ns, "indicator": sa.capa_indicator(r, ns)}
            for r in ("execute anti-debugging instructions", "check for time delay via GetTickCount")]
    f = by_id(sa.analyze({"isdebuggerpresent": "KERNEL32.dll"}, set(), capa_hits=hits))
    assert f["DEBUGGER_CHECK"]["confidence"] == "low"
    assert sa.capa_indicator("check for debugger via API", ns) == "DEBUGGER_CHECK"


def test_capa_mapping_and_medium():
    assert sa.capa_indicator("check for debugger via API", "anti-analysis/anti-debugging") == "DEBUGGER_CHECK"
    assert sa.capa_indicator("reference anti-VM strings", "anti-analysis/anti-vm") == "VM_REGISTRY_CHECK"
    f = by_id(sa.analyze({}, set(), capa_hits=[{"rule": "check for time delay via GetTickCount",
                                                   "namespace": "anti-analysis", "indicator": "LONG_SLEEP"}]))
    assert f["LONG_SLEEP"]["confidence"] == "medium"


# --- reading helpers ---
def test_hashes_and_strings():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.bin"
        p.write_bytes(b"abc\x00VMware Tools\x00\x02" + "VBoxGuest".encode("utf-16le"))
        h = sa.file_hashes(p)
        assert h["size_bytes"] == len(p.read_bytes())
        s = sa.read_strings(p)
        assert "vmware tools" in s and "vboxguest" in s


def test_sha256_of_known_text():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "abc.txt"
        p.write_bytes(b"abc")
        assert sa.file_hashes(p)["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_findings_are_valid_json():
    f = sa.analyze({"isdebuggerpresent": K}, set())
    assert json.loads(json.dumps(f)) == f


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"All {len(tests)} tests passed.")
