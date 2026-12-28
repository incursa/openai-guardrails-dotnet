"""Regression tests for direct dependencies, independent of transitive resolution."""
from copy import deepcopy
from pathlib import Path
import runpy
import unittest

CHECK = runpy.run_path(str(Path(__file__).with_name("check-package-consumer.py")))


class PackageTests(unittest.TestCase):
    def test_dependency_drift(self):
        package_id = "Incursa.OpenAI.Guardrails"
        package = {
            "packageDependencies": {"net8.0": [], "net10.0": []},
            "frameworkReferences": {},
        }
        check = CHECK["check_direct_dependencies"]
        check(package_id, package)
        for mutate in (
            lambda p: p["packageDependencies"]["net8.0"].append({"id": "Unexpected", "version": "1"}),
            lambda p: p["packageDependencies"]["net10.0"].append({"id": "Unexpected", "version": "1"}),
            lambda p: p["frameworkReferences"].update({"net8.0": ["Microsoft.AspNetCore.App"]}),
            lambda p: p["packageDependencies"].pop("net10.0"),
        ):
            changed = deepcopy(package)
            mutate(changed)
            with self.assertRaises(ValueError):
                check(package_id, changed)
