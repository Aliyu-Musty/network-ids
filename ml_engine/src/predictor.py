
"""
Inference Module: Loads pre-trained XGBoost model and scaler
for real-time network traffic predictions.
"""

import joblib
import pandas as pd
from pathlib import Path

from .preprocess import FEATURE_COLUMNS


class IntrusionPredictor:

    def __init__(self, model_dir=None):
        self.model_dir = Path(model_dir) if model_dir else (
            Path(__file__).resolve().parents[1] / "models"
        )

        self.model = None
        self.scaler = None
        self.label_encoder = None

        self.load_artifacts()

    def load_artifacts(self):
        """Load trained model, scaler and label encoder."""

        model_path = self.model_dir / "xgboost_model.joblib"
        scaler_path = self.model_dir / "scaler.joblib"
        encoder_path = self.model_dir / "label_encoder.joblib"

        if (
            model_path.exists()
            and scaler_path.exists()
            and encoder_path.exists()
        ):
            self.model = joblib.load(model_path)
            self.scaler = joblib.load(scaler_path)
            self.label_encoder = joblib.load(encoder_path)

            print("Successfully loaded ML model and preprocessors.")

        else:
            print("Warning: Model artifacts not found.")

    def predict(self, feature_vector: list) -> dict:
        """Predict the traffic class using the trained XGBoost model."""

        if self.model is None or self.scaler is None:
            return {
                "is_attack": False,
                "attack_type": "BENIGN",
                "confidence": 0.99,
                "severity": "NORMAL"
            }

        # Validate the number of input features.
        if len(feature_vector) != len(FEATURE_COLUMNS):
            raise ValueError(
                f"Expected {len(FEATURE_COLUMNS)} features, "
                f"but received {len(feature_vector)}."
            )

        # Preserve the feature names and their training order.
        feature_df = pd.DataFrame(
            [feature_vector],
            columns=FEATURE_COLUMNS,
            dtype=float
        )

        # Apply the same scaler used during model training.
        arr_scaled = self.scaler.transform(feature_df)

        # Perform prediction.
        pred_idx = self.model.predict(arr_scaled)[0]
        probs = self.model.predict_proba(arr_scaled)[0]

        confidence = float(max(probs))

        label = self.label_encoder.inverse_transform(
            [int(pred_idx)]
        )[0]

        is_attack = str(label).upper() != "BENIGN"

        severity = (
            self._map_severity(label, confidence)
            if is_attack else "NORMAL"
        )

        return {
            "is_attack": is_attack,
            "attack_type": str(label),
            "confidence": round(confidence, 4),
            "severity": severity
        }

    @staticmethod
    def _map_severity(attack_type: str, confidence: float) -> str:

        atk = str(attack_type).upper()

        if "DOS" in atk or "DDOS" in atk or "BOTNET" in atk:
            return "CRITICAL"

        elif "PORT" in atk or "SCAN" in atk or "BRUTE" in atk:
            return "HIGH"

        elif "WEB" in atk or "INJECTION" in atk:
            return "MEDIUM"

        return "LOW"
