"""Tests for detection_engine.py. Run:  python test_detection_engine.py"""
import unittest

from detection_engine import merge


def rec(id_, source, confidence, evidence="x"):
    return {"id": id_, "source": source, "technique": "T1497.001", "description": "d",
            "evidence": evidence, "confidence": confidence}


class EngineTests(unittest.TestCase):
    def one(self, static=(), behavior=(), env=()):
        return {d["id"]: d for d in merge(list(static), list(behavior), list(env))}

    def test_static_and_behavior_agree_gives_high(self):
        d = self.one(static=[rec("VM_REGISTRY_CHECK", "static", "medium")],
                     behavior=[rec("VM_REGISTRY_CHECK", "behavior", "medium")])
        self.assertEqual(d["VM_REGISTRY_CHECK"]["confidence"], "high")
        self.assertEqual(d["VM_REGISTRY_CHECK"]["sources"], ["static", "behavior"])

    def test_duplicates_removed(self):
        same = rec("VM_REGISTRY_CHECK", "behavior", "medium", "open vmmouse.sys")
        d = self.one(behavior=[same, dict(same)])
        self.assertEqual(len(d["VM_REGISTRY_CHECK"]["evidence_items"]), 1)

    def test_long_sleep_needs_gettickcount64(self):
        beh = [rec("LONG_SLEEP", "behavior", "low")]
        self.assertEqual(self.one(behavior=beh)["LONG_SLEEP"]["confidence"], "low")
        tick = [rec("LONG_SLEEP", "static", "low", "Found: gettickcount64 (import)")]
        self.assertEqual(self.one(static=tick, behavior=beh)["LONG_SLEEP"]["confidence"], "medium")

    def test_environment_alone_is_never_a_detection(self):
        self.assertEqual(self.one(env=[rec("HARDWARE_CHECK", "environment", "low")]), {})

    def test_environment_raises_medium_but_not_low(self):
        env = [rec("VM_MAC_CHECK", "environment", "low")]
        medium = self.one(static=[rec("VM_MAC_CHECK", "static", "medium")], env=env)
        low = self.one(static=[rec("VM_MAC_CHECK", "static", "low")], env=env)
        self.assertEqual(medium["VM_MAC_CHECK"]["confidence"], "high")
        self.assertEqual(low["VM_MAC_CHECK"]["confidence"], "low")   # keeps harmless programs at 0

    def test_attack_mapping(self):
        d = self.one(static=[rec("DEBUGGER_CHECK", "static", "low")])
        self.assertEqual(d["DEBUGGER_CHECK"]["technique"], "T1622")


if __name__ == "__main__":
    unittest.main(verbosity=2)
