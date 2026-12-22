import tempfile
import unittest
from pathlib import Path

from xr6_inspector import compat_plan


class CompatPlanTests(unittest.TestCase):
    def test_plan_without_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "compat-plan.json"
            report = compat_plan.generate(None, path)
            self.assertTrue(path.is_file())
            self.assertIn("sep-keybag", report["open_task_ids"])
            self.assertIn("activation", report["open_task_ids"])
            self.assertIn("kernel-32bit-abi", report["runtime_provided_ids"])
            self.assertIn("aarch32-el0", report["runtime_provided_ids"])
            self.assertTrue(report["readiness"]["offline_tooling"])
            self.assertTrue(report["readiness"]["runtime_implemented"])
            self.assertTrue(report["readiness"]["runtime_patched_for_6_1_3"])
            self.assertFalse(report["readiness"]["runtime_built"])
            self.assertFalse(report["readiness"]["userland_audited"])
            self.assertFalse(report["readiness"]["hardware_boot_verified"])
            self.assertFalse(report["hardware_verified"])
            self.assertTrue(all(task["status"] in {"open", "runtime-provided", "offline-ready"}
                                for task in report["tasks"]))
            self.assertIn("kernel-patch-engine", report["completed_offline"])
            self.assertIn("portquarry-xr6-patches", report["completed_offline"])
            self.assertIn("userland inventory", report["observations"][0])

    def test_plan_with_inventory_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "compat-plan.json"
            inventory = {
                "mach_o": {"total": 12, "bits_32": 11, "bits_64": 1, "fat": 0},
                "architectures": {"armv7s": 11, "arm64": 1},
                "arm64_binary_count": 1,
                "springboard_present": False,
                "launchd_present": True,
                "dyld_present": True,
                "libsystem_present": True,
                "system_version": {"ProductVersion": "6.1.3", "ProductBuildVersion": "10B329"},
            }
            report = compat_plan.generate(inventory, path)
            self.assertTrue(report["readiness"]["userland_audited"])
            self.assertTrue(report["readiness"]["runtime_implemented"])
            joined = " ".join(report["observations"])
            self.assertIn("12 Mach-O files", joined)
            self.assertIn("ARM64", joined)
            self.assertIn("SpringBoard binary is missing", joined)
            self.assertIn("6.1.3 (10B329)", joined)
            self.assertIn("completed_offline", report)
            self.assertIn("volume-plan", report["completed_offline"])
            self.assertIn("system-deploy", report["completed_offline"])


if __name__ == "__main__":
    unittest.main()
