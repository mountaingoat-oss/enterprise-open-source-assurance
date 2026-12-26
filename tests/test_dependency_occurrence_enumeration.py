from scripts.remediation.dependency_paths import enumerate_all_package_occurrences


def _node(node_id, name, version, package_id=None):
    return {
        "node_id": node_id,
        "package_name": name,
        "version": version,
        "purl": f"pkg:maven/org.example/{name}@{version}",
        "canonical_package_id": package_id,
        "attributes": {},
    }


def test_enumerates_direct_and_every_transitive_occurrence_including_omitted_edges():
    target_id = "pkg-target"
    target_purl = "pkg:maven/org.example/amqp-client@5.35.0"
    graph = {
        "schema_version": "1",
        "collection_status": "complete",
        "nodes": [
            _node("direct-target", "amqp-client", "5.35.0", target_id),
            _node("root-a", "metrics-graphite", "4.2.40"),
            _node("root-b", "other-parent", "1.0.0"),
            _node("target-a", "amqp-client", "5.35.0", target_id),
            _node("target-b", "amqp-client", "5.35.0", target_id),
        ],
        "edges": [
            {"edge_id": "edge-a", "from_node_id": "root-a", "to_node_id": "target-a",
             "resolution_status": "omitted",
             "attributes": {"module_selector": "module-a", "occurrence_index": 10,
                            "omission_reason": "conflict: 5.38.0"}},
            {"edge_id": "edge-b", "from_node_id": "root-b", "to_node_id": "target-b",
             "resolution_status": "selected",
             "attributes": {"module_selector": "module-a", "occurrence_index": 11,
                            }},
        ],
        "modules": [{
            "module_path": "module-a", "module_id": "module-a",
            "module_name": "Module A", "root_node_ids": ["direct-target", "root-a", "root-b"],
        }],
    }
    associations = [
        {"module_selector": "module-a", "record": {
            "ecosystem": "maven", "occurrence_index": 10, "resolution_status": "omitted", "scope": "compile"}},
        {"module_selector": "module-a", "record": {
            "ecosystem": "maven", "occurrence_index": 11, "resolution_status": "selected", "scope": "test"}},
    ]
    result = enumerate_all_package_occurrences(
        target_id, target_purl, associations, [("maven", "abc123", graph)], "abc123"
    )
    occurrences = result["occurrences"]
    assert [item["occurrence_type"] for item in occurrences].count("direct") == 1
    assert [item["occurrence_type"] for item in occurrences].count("transitive") == 2
    omitted = next(item for item in occurrences if item["resolution_status"] == "omitted")
    assert omitted["scope"] == "compile"
    selected = next(item for item in occurrences if item["resolution_status"] == "selected")
    assert selected["scope"] == "test"
    assert omitted["omission_reason"] == "conflict: 5.38.0"
    assert omitted["parent_dependency"]["package_name"] == "metrics-graphite"
    assert result["reconciliation"]["unmatched_associations"] == 0


def test_transitive_scope_falls_back_to_parent_node_attributes_when_association_has_none():
    target_id = "pkg-target"
    target_purl = "pkg:maven/org.example/amqp-client@5.35.0"
    root = _node("root", "metrics-graphite", "4.2.40")
    root["attributes"]["scope"] = "test"
    target = _node("target", "amqp-client", "5.35.0", target_id)
    graph = {
        "collection_status": "complete",
        "nodes": [root, target],
        "edges": [{
            "edge_id": "edge-parent-scope",
            "from_node_id": "root",
            "to_node_id": "target",
            "resolution_status": "selected",
            "attributes": {"module_selector": "module-a", "occurrence_index": 42},
        }],
        "modules": [{"module_path": "module-a", "root_node_ids": ["root"]}],
    }
    associations = [{"module_selector": "module-a", "record": {
        "ecosystem": "maven", "occurrence_index": 42,
    }}]
    result = enumerate_all_package_occurrences(
        target_id, target_purl, associations, [("maven", "abc123", graph)], "abc123"
    )
    occurrence = next(item for item in result["occurrences"] if item["occurrence_type"] == "transitive")
    assert occurrence["association_match"] is True
    assert occurrence["scope"] == "test"


def test_reports_unmatched_associations_and_missing_graph_coverage():
    target_id = "pkg-target"
    target_purl = "pkg:maven/org.example/amqp-client@5.35.0"
    graph = {
        "collection_status": "complete",
        "nodes": [_node("root", "amqp-client", "5.35.0", target_id)],
        "edges": [],
        "modules": [{"module_path": "module-a", "root_node_ids": ["root"]}],
    }
    associations = [{"module_selector": "module-a", "record": {
        "ecosystem": "maven", "occurrence_index": 999,
    }}]
    result = enumerate_all_package_occurrences(
        target_id, target_purl, associations, [("maven", "abc123", graph)], "abc123"
    )
    assert len(result["occurrences"]) == 1
    assert result["occurrences"][0]["occurrence_type"] == "direct"
    assert result["reconciliation"]["unmatched_associations"] == 1
    assert result["reconciliation"]["complete"] is False
