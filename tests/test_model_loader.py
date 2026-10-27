import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import joblib
from scapy.all import IP, Raw, TCP

from ai.detector import ThreatDetector
from ai.feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ai.feature_extractor import extract_features
from ai.flow_tracker import FlowTracker
from ai.model_loader import ModelLoader
from core.parser import get_packet_metadata


class CompatibleModel:
    n_features_in_ = len(FEATURE_NAMES)
    classes_ = ("BENIGN", "SUSPICIOUS")

    @staticmethod
    def predict(values):
        return ["SUSPICIOUS"]

    @staticmethod
    def predict_proba(values):
        return [[0.1, 0.9]]


class ModelLoaderTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.model_path = self.root / "model.joblib"
        self.metadata_path = self.root / "metadata.json"
        self.model_path.write_bytes(b"trusted test fixture placeholder")

    @staticmethod
    def metadata(**updates):
        metadata = {
            "model_name": "test-model",
            "model_version": "1.0",
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "features": list(FEATURE_NAMES),
            "classes": ["BENIGN", "SUSPICIOUS"],
        }
        metadata.update(updates)
        return metadata

    def write_metadata(self, metadata):
        self.metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    def load_with_model(self, model, metadata=None):
        self.write_metadata(metadata or self.metadata())
        with patch("ai.model_loader.joblib.load", return_value=model):
            return ModelLoader(self.model_path, self.metadata_path)

    def test_valid_model_requires_and_matches_full_runtime_contract(self):
        loader = self.load_with_model(CompatibleModel())

        self.assertTrue(loader.available)
        self.assertIsNone(loader.error)

    def test_synthetic_packet_runs_through_runtime_ai_with_local_fixture(self):
        packet = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=41000, dport=443, flags="S") / Raw(load=b"fixture")
        packet.time = 100.0
        metadata = get_packet_metadata(packet)
        flow_context = FlowTracker().observe(packet, metadata, timestamp=100.0)
        features = extract_features(packet, metadata, flow_context)
        self.assertEqual(23, len(features))
        self.assertTrue(all(isinstance(value, float) for value in features))
        self.assertEqual(41000.0, features[FEATURE_NAMES.index("source_port")])
        self.assertEqual(443.0, features[FEATURE_NAMES.index("destination_port")])
        self.assertEqual(1.0, features[FEATURE_NAMES.index("protocol_tcp")])

        self.write_metadata(self.metadata())
        # This estimator is a local, purpose-built fixture; no production model
        # is deserialized by this test.
        joblib.dump(CompatibleModel(), self.model_path)
        loader = ModelLoader(self.model_path, self.metadata_path)
        result = ThreatDetector(loader).predict(features)

        self.assertTrue(result["available"])
        self.assertEqual("SUSPICIOUS", result["label"])
        self.assertEqual(0.9, result["confidence"])
        self.assertEqual(72, result["risk_score"])
        self.assertEqual("1.0", result["model_version"])

    def test_missing_feature_count_is_unavailable_instead_of_assumed(self):
        model = type("NoFeatureCountModel", (), {
            "classes_": CompatibleModel.classes_,
            "predict": CompatibleModel.predict,
        })()
        loader = self.load_with_model(model)

        self.assertFalse(loader.available)
        self.assertIn("n_features_in_", loader.error)

    def test_incorrect_feature_count_is_rejected(self):
        model = type("WrongFeatureCountModel", (), {
            "n_features_in_": len(FEATURE_NAMES) - 1,
            "classes_": CompatibleModel.classes_,
            "predict": CompatibleModel.predict,
        })()
        loader = self.load_with_model(model)

        self.assertFalse(loader.available)
        self.assertIn("feature count", loader.error)

    def test_schema_features_and_model_version_are_required(self):
        for update, expected in (
            ({"feature_schema_version": "wrong"}, "schema version"),
            ({"features": list(reversed(FEATURE_NAMES))}, "feature names"),
            ({"model_version": ""}, "model_version"),
        ):
            with self.subTest(update=update):
                loader = self.load_with_model(CompatibleModel(), self.metadata(**update))
                self.assertFalse(loader.available)
                self.assertIn(expected, loader.error)

    def test_classes_must_match_model_and_metadata(self):
        wrong_metadata = self.metadata(classes=["BENIGN"])
        loader = self.load_with_model(CompatibleModel(), wrong_metadata)
        self.assertFalse(loader.available)
        self.assertIn("model classes", loader.error)

    def test_model_without_predict_is_rejected(self):
        model = type("NoPredictModel", (), {
            "n_features_in_": len(FEATURE_NAMES),
            "classes_": CompatibleModel.classes_,
        })()
        loader = self.load_with_model(model)
        self.assertFalse(loader.available)
        self.assertIn("predict method", loader.error)

    def test_oversized_metadata_is_rejected_before_deserialization(self):
        self.metadata_path.write_text(" " * (256 * 1024 + 1), encoding="utf-8")
        with patch("ai.model_loader.joblib.load") as load_model:
            loader = ModelLoader(self.model_path, self.metadata_path)

        self.assertFalse(loader.available)
        self.assertIn("size limit", loader.error)
        load_model.assert_not_called()

    def test_missing_metadata_is_unavailable_without_deserialization(self):
        with patch("ai.model_loader.joblib.load") as load_model:
            loader = ModelLoader(self.model_path, self.metadata_path)

        self.assertFalse(loader.available)
        self.assertIn("metadata", loader.error)
        load_model.assert_not_called()

    def test_invalid_metadata_json_is_unavailable_without_deserialization(self):
        self.metadata_path.write_text("{invalid json", encoding="utf-8")
        with patch("ai.model_loader.joblib.load") as load_model:
            loader = ModelLoader(self.model_path, self.metadata_path)

        self.assertFalse(loader.available)
        self.assertTrue(loader.error)
        load_model.assert_not_called()

    def test_malformed_serialized_fixture_fails_safely(self):
        self.write_metadata(self.metadata())
        self.model_path.write_bytes(b"not a serialized model")

        loader = ModelLoader(self.model_path, self.metadata_path)

        self.assertFalse(loader.available)
        self.assertTrue(loader.error)

    def test_network_model_path_is_rejected_without_loading(self):
        with patch("ai.model_loader.joblib.load") as load_model:
            loader = ModelLoader(r"\\example.invalid\share\model.joblib", self.metadata_path)

        self.assertFalse(loader.available)
        self.assertIn("local files", loader.error)
        load_model.assert_not_called()


if __name__ == "__main__":
    unittest.main()
