import unittest

from scripts.ingest_dependency_graph import make_chunks


class DependencyGraphChunkTests(unittest.TestCase):
    def test_modules_are_split_without_loss(self):
        modules = [
            {"module": f"org.example:module-{i}:1.0", "module_selector": f"module-{i}",
             "nodes": [{"coordinate": f"org.example:module-{i}:1.0"}], "edges": []}
            for i in range(5)
        ]
        metadata = {
            "schema_version": "1.4-reactor-transitive-batched-occurrences",
            "source_commit": "a" * 40,
            "collection_status": "complete",
            "modules_discovered": 5,
            "modules_selected": 5,
            "modules_resolved": 5,
            "modules_failed": 0,
            "integrity_errors": [],
        }
        chunks = make_chunks(modules, metadata, "run-1", "a" * 40, "Apache NiFi")
        flattened = [module for chunk in chunks for module in chunk]
        self.assertEqual(flattened, modules)

    def test_single_oversized_module_is_rejected(self):
        module = {"module": "huge", "module_selector": "huge",
                  "nodes": [{"coordinate": "x" * (4 * 1024 * 1024)}], "edges": []}
        with self.assertRaises(ValueError):
            make_chunks([module], {}, "run-1", "a" * 40, "Apache NiFi")


if __name__ == "__main__":
    unittest.main()
