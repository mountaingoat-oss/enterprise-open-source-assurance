import unittest

from scripts.ingest_normalized_dependency_graph import MAX_CHUNK_BYTES, make_chunks


class NormalizedGraphChunkingTests(unittest.TestCase):
    def graph(self):
        return {
            "schema_version": "1.0",
            "assessment_id": "run-1",
            "source_repository": "example/repo",
            "source_commit": "a" * 40,
            "product": "Example",
            "ecosystem": "npm",
            "collection_status": "complete",
            "collector": {"name": "test", "version": "1"},
            "completeness": {"modules_collected": 1, "nodes_collected": 80, "edges_collected": 79},
            "modules": [{"module_id": "m1", "module_name": "web", "module_path": ".", "root_node_ids": ["n0"]}],
            "nodes": [{"node_id": f"n{i}", "package_name": "package-" + ("x" * 30000), "version": "1.0.0"} for i in range(80)],
            "edges": [{"edge_id": f"e{i}", "from_node_id": f"n{i}", "to_node_id": f"n{i+1}"} for i in range(79)],
        }

    def test_chunks_preserve_every_record_and_stay_bounded(self):
        graph = self.graph()
        metadata, chunks = make_chunks(graph)
        self.assertGreater(len(chunks), 1)
        self.assertEqual(metadata["completeness"], graph["completeness"])
        for chunk in chunks:
            envelope = {
                "assessment_id": graph["assessment_id"],
                "ecosystem": graph["ecosystem"],
                "source_commit": graph["source_commit"],
                "product": graph["product"],
                "chunk_index": 0,
                "total_chunks": len(chunks),
                "graph_metadata": metadata,
                **chunk,
            }
            import json
            size = len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            self.assertLessEqual(size, MAX_CHUNK_BYTES)
        for key in ("modules", "nodes", "edges"):
            self.assertEqual(graph[key], [item for chunk in chunks for item in chunk[key]])

    def test_rejects_single_record_larger_than_chunk_limit(self):
        graph = self.graph()
        graph["nodes"] = [{"node_id": "huge", "payload": "x" * (MAX_CHUNK_BYTES + 1)}]
        graph["modules"] = []
        graph["edges"] = []
        with self.assertRaises(ValueError):
            make_chunks(graph)


if __name__ == "__main__":
    unittest.main()
