import unittest

from dashboard.inventory_read_model import classify_dependency_exposure


class InventoryExposureFallbackTests(unittest.TestCase):
    def test_omitted_only_legacy_package_is_not_defaulted_to_active(self):
        presence, exposure, active = classify_dependency_exposure(
            {"name": "amqp-client", "version": "5.35.0"},
            [{"resolution_status": "omitted", "omission_reason": "conflict: 5.38.0"}],
        )
        self.assertEqual(presence, "omitted_only")
        self.assertEqual(exposure, "omitted_dependency")
        self.assertFalse(active)

    def test_selected_occurrence_wins_when_selected_and_omitted_paths_coexist(self):
        presence, exposure, active = classify_dependency_exposure(
            {"name": "amqp-client", "version": "5.38.0"},
            [{"resolution_status": "selected"}, {"resolution_status": "omitted"}],
        )
        self.assertEqual(presence, "resolved")
        self.assertEqual(exposure, "active")
        self.assertTrue(active)

    def test_no_maven_occurrence_is_inventory_only_not_active(self):
        presence, exposure, active = classify_dependency_exposure(
            {"name": "unassociated", "version": "1.0"},
            [],
        )
        self.assertEqual(presence, "inventory_only")
        self.assertEqual(exposure, "inventory_only")
        self.assertFalse(active)

    def test_explicit_canonical_classification_is_preserved(self):
        presence, exposure, active = classify_dependency_exposure(
            {"dependency_presence": "resolved", "exposure_status": "active",
             "active_dependency": True},
            [{"resolution_status": "omitted"}],
        )
        self.assertEqual(presence, "resolved")
        self.assertEqual(exposure, "active")
        self.assertTrue(active)


if __name__ == "__main__":
    unittest.main()
