"""
Detection Service: Orchestrates feature extraction, XGBoost inference,
and notifies connected WebSockets / persists alerts.
"""
import sys
import os

# Add ml_engine to sys.path if not present
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../")))
from ml_engine.src.predictor import IntrusionPredictor
from app.services.feature_extractor import FlowFeatureExtractor

class DetectionEngine:
    def __init__(self):
        self.predictor = IntrusionPredictor()
        self.extractor = FlowFeatureExtractor()
        self.confidence_threshold = 0.75

    def _apply_threshold(self, prediction: dict) -> dict:
        if prediction.get("is_attack") and prediction.get("confidence", 0.0) < self.confidence_threshold:
            return {
                **prediction,
                "is_attack": False,
                "severity": "NORMAL",
            }
        return prediction

    def process_packet(self, packet):
        """
        Extracts features from packet flow, runs XGBoost classification,
        and returns detection alert dictionary if flow finished.
        """
        metadata, features = self.extractor.process_packet(packet)
        if metadata and features:
            prediction = self._apply_threshold(self.predictor.predict(features))
            return {
                **metadata,
                **prediction
            }
        return None

    def process_expired_flows(self):
        """Classifies any idle flows that have timed out."""
        alerts = []
        for metadata, features in self.extractor.flush_expired_flows():
            prediction = self._apply_threshold(self.predictor.predict(features))
            alerts.append({
                **metadata,
                **prediction
            })
        return alerts

detection_engine = DetectionEngine()
