import unittest

from app.api import assess_feature_domain, feature_profile, required_features


class FeatureDomainTests(unittest.TestCase):
    def test_training_profile_covers_all_live_model_features(self):
        self.assertIsInstance(feature_profile, dict)
        self.assertEqual(set(feature_profile["features"]), set(required_features))

    def test_in_range_training_row_is_eligible(self):
        row = {}
        for name, spec in feature_profile["features"].items():
            if spec["type"] == "categorical":
                row[name] = spec["levels"][0]
            else:
                row[name] = spec["min"]
        self.assertEqual(assess_feature_domain(row), [])

    def test_out_of_training_range_and_unseen_category_are_withheld(self):
        row = {}
        for name, spec in feature_profile["features"].items():
            if spec["type"] == "categorical":
                row[name] = spec["levels"][0]
            else:
                row[name] = spec["min"]
        row["swin"] = feature_profile["features"]["swin"]["max"] + 1
        row["proto"] = "unseen-protocol"
        self.assertEqual(set(assess_feature_domain(row)), {"proto", "swin"})


if __name__ == "__main__":
    unittest.main()
