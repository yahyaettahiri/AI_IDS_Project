"""
IDS Service - Wraps the existing XGBoost interface for the dashboard backend.
"""
import json
import warnings
from pathlib import Path
from typing import List, Optional, Union, Dict, Any
import numpy as np
import pandas as pd
import joblib
from xgboost import XGBClassifier

from app.core.config import settings


class IDSService:
    """Service for IDS model inference and management."""
    
    # Class mapping from metadata
    CLASSES = {
        0: "BENIGN",
        1: "Bot",
        2: "DDoS",
        3: "DoS GoldenEye",
        4: "DoS Hulk",
        5: "DoS Slowhttptest",
        6: "DoS slowloris",
        7: "FTP-Patator",
        8: "Heartbleed",
        9: "Infiltration",
        10: "PortScan",
        11: "SSH-Patator",
        12: "Web Attack - Brute Force",
        13: "Web Attack - Sql Injection",
        14: "Web Attack - XSS"
    }
    
    RARE_CLASSES = [
        "Bot", "Heartbleed", "Infiltration",
        "Web Attack - Brute Force", "Web Attack - Sql Injection", "Web Attack - XSS"
    ]
    
    # Attack severity mapping for dashboard visualization
    SEVERITY = {
        "BENIGN": "info",
        "Bot": "critical",
        "DDoS": "critical",
        "DoS GoldenEye": "high",
        "DoS Hulk": "high",
        "DoS Slowhttptest": "high",
        "DoS slowloris": "high",
        "FTP-Patator": "medium",
        "Heartbleed": "critical",
        "Infiltration": "critical",
        "PortScan": "medium",
        "SSH-Patator": "medium",
        "Web Attack - Brute Force": "high",
        "Web Attack - Sql Injection": "critical",
        "Web Attack - XSS": "high"
    }
    
    # Attack categories for grouping
    CATEGORIES = {
        "BENIGN": "Benign",
        "Bot": "Botnet",
        "DDoS": "DoS",
        "DoS GoldenEye": "DoS",
        "DoS Hulk": "DoS",
        "DoS Slowhttptest": "DoS",
        "DoS slowloris": "DoS",
        "FTP-Patator": "Brute Force",
        "Heartbleed": "Exploit",
        "Infiltration": "APT",
        "PortScan": "Reconnaissance",
        "SSH-Patator": "Brute Force",
        "Web Attack - Brute Force": "Brute Force",
        "Web Attack - Sql Injection": "Web Attack",
        "Web Attack - XSS": "Web Attack"
    }
    
    def __init__(self):
        self._model: Optional[Any] = None
        self._active_model_name: str = "XGBoost"
        self._scaler = None
        self._encoder = None
        self._feature_columns: Optional[List[str]] = None
        self._metadata: Optional[dict] = None
        self._loaded = False
        self._test_samples_by_label: Optional[Dict[str, np.ndarray]] = None
        self._test_sample_counts: Dict[str, int] = {}
        self._test_sample_cache_limit = 100

    def load(self) -> "IDSService":
        """Load the model, scaler, encoder, feature columns, and metadata."""
        if self._loaded:
            return self
        
        import time
        start_time = time.time()
            
        # Load metadata
        if settings.METADATA_PATH.is_file():
            with open(settings.METADATA_PATH, "r", encoding="utf-8") as f:
                self._metadata = json.load(f)
        else:
            self._metadata = {}
        
        # Load feature columns
        self._feature_columns = list(joblib.load(settings.FEATURES_PATH))
        
        # Load label encoder
        self._encoder = joblib.load(settings.ENCODER_PATH)
        
        # Load scaler
        self._scaler = joblib.load(settings.SCALER_PATH)
        
        # Validate consistency
        if list(self._scaler.feature_names_in_) != self._feature_columns:
            raise ValueError("Scaler feature names don't match feature_columns.pkl")
        
        encoder_classes = list(self._encoder.classes_)
        expected_classes = [self.CLASSES[i] for i in range(len(self.CLASSES))]
        if encoder_classes != expected_classes:
            warnings.warn(
                f"Encoder classes don't match expected: {encoder_classes} vs {expected_classes}",
                UserWarning
            )
        
        # Load XGBoost model
        self._model = XGBClassifier(n_jobs=2)
        self._model.load_model(settings.XGBOOST_MODEL_PATH)
        
        # Validate model
        if self._model.n_features_in_ != len(self._feature_columns):
            raise ValueError(
                f"Model expects {self._model.n_features_in_} features, "
                f"but feature_columns has {len(self._feature_columns)}"
            )
        
        self._metadata["load_seconds"] = round(time.time() - start_time, 2)
        
        # Enrich metadata with evaluation results from results.csv if available
        results_csv = settings.PROJECT_ROOT / "reports" / "machine_learning" / "results.csv"
        if results_csv.is_file() and "models" not in self._metadata:
            try:
                df_res = pd.read_csv(results_csv)
                xgb_row = df_res[df_res["model"].str.lower() == "xgboost"]
                if not xgb_row.empty:
                    row = xgb_row.iloc[0]
                    self._metadata["test_rows"] = int(row["test_rows"])
                    self._metadata["models"] = {
                        "XGBoost": {
                            "train_rows": int(row["train_rows"]),
                            "training": {
                                "training_seconds": float(row["training_seconds"]),
                                "prediction_seconds": float(row["prediction_seconds"]),
                            },
                            "metrics": {
                                "accuracy": float(row["accuracy"]),
                                "f1_macro": float(row["f1_macro"]),
                                "f1_weighted": float(row["f1_weighted"]),
                                "precision_weighted": float(row["precision_weighted"]),
                                "recall_weighted": float(row["recall_weighted"]),
                            }
                        }
                    }
            except Exception as e:
                warnings.warn(f"Could not load results.csv: {e}", UserWarning)

        self._loaded = True
        return self
    
    @property
    def feature_columns(self) -> List[str]:
        if self._feature_columns is None:
            self.load()
        return self._feature_columns
    
    @property
    def class_names(self) -> List[str]:
        return [self.CLASSES[i] for i in range(len(self.CLASSES))]
    
    @property
    def is_loaded(self) -> bool:
        return self._model is not None
    
    def preprocess(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> np.ndarray:
        """Preprocess input data for prediction."""
        if self._feature_columns is None or self._scaler is None:
            self.load()
        
        # Convert to DataFrame if needed
        if isinstance(data, np.ndarray):
            if data.shape[1] != len(self._feature_columns):
                raise ValueError(
                    f"Input array has {data.shape[1]} features, expected {len(self._feature_columns)}"
                )
            df = pd.DataFrame(data, columns=self._feature_columns, dtype=np.float32)
        elif isinstance(data, list):
            df = pd.DataFrame(data, columns=self._feature_columns, dtype=np.float32)
        elif isinstance(data, pd.DataFrame):
            missing = set(self._feature_columns) - set(data.columns)
            if missing:
                raise ValueError(f"Missing required columns: {missing}")
            df = data[self._feature_columns].astype(np.float32)
        else:
            raise TypeError(f"Unsupported input type: {type(data)}")
        
        # Check for non-finite values
        if not np.isfinite(df.values).all():
            raise ValueError("Input contains non-finite values (NaN or Inf)")
        
        # Apply scaler
        X_scaled = self._scaler.transform(df.values).astype(np.float32)
        return X_scaled
    
    def predict(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> np.ndarray:
        """Predict class labels for input data."""
        if self._model is None:
            self.load()
        X = self.preprocess(data)
        return self._model.predict(X)
    
    def predict_proba(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> np.ndarray:
        """Predict class probabilities for input data."""
        if self._model is None:
            self.load()
        X = self.preprocess(data)
        return self._model.predict_proba(X)
    
    def predict_labels(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> List[str]:
        """Predict human-readable class labels."""
        predictions = self.predict(data)
        return [self.CLASSES[int(pred)] for pred in predictions]
    
    def predict_with_details(
        self, 
        data: Union[pd.DataFrame, np.ndarray, List[List[float]]],
        top_k: int = 3,
        already_scaled: bool = False,
    ) -> List[Dict[str, Any]]:
        """Predict with detailed results including probabilities."""
        if self._model is None:
            self.load()
        
        if already_scaled:
            X = np.asarray(data, dtype=np.float32)
            if X.ndim == 1:
                X = X.reshape(1, -1)
            if X.ndim != 2 or X.shape[1] != len(self._feature_columns):
                raise ValueError(
                    f"Expected a 2D array with {len(self._feature_columns)} features per flow"
                )
            if not np.isfinite(X).all():
                raise ValueError("Input contains non-finite values (NaN or Inf)")
        else:
            X = self.preprocess(data)

        probabilities = self._model.predict_proba(X)
        predictions = self._model.predict(X)
        
        results = []
        for i, (pred, probs) in enumerate(zip(predictions, probabilities)):
            pred_idx = int(pred)
            top_indices = np.argsort(probs)[::-1][:top_k]
            top_predictions = [
                {
                    "class_id": int(idx),
                    "class_name": self.CLASSES[idx],
                    "probability": float(probs[idx])
                }
                for idx in top_indices
            ]
            
            results.append({
                "sample_index": i,
                "predicted_class_id": pred_idx,
                "predicted_class_name": self.CLASSES[pred_idx],
                "confidence": float(probs[pred_idx]),
                "top_predictions": top_predictions,
                "is_attack": pred_idx != 0,
                "is_rare_class": self.CLASSES[pred_idx] in self.RARE_CLASSES,
                "severity": self.SEVERITY.get(self.CLASSES[pred_idx], "unknown"),
                "category": self.CATEGORIES.get(self.CLASSES[pred_idx], "Unknown")
            })
        
        return results

    def _load_test_sample_cache(self) -> None:
        """Cache a small, representative sample from the held-out CIC-IDS2017 test set."""
        if self._test_samples_by_label is not None:
            return
        if self._feature_columns is None:
            self.load()

        test_path = settings.DATA_DIR / "test.csv"
        if not test_path.is_file():
            raise FileNotFoundError(
                f"Simulation needs the preprocessed test set at {test_path}"
            )

        columns = [*self._feature_columns, "Label"]
        dtypes = {column: np.float32 for column in self._feature_columns}
        dtypes["Label"] = "string"
        rng = np.random.default_rng(42)
        sample_cache: Dict[str, np.ndarray] = {}
        priority_cache: Dict[str, np.ndarray] = {}
        sample_counts: Dict[str, int] = {}

        for chunk in pd.read_csv(
            test_path,
            usecols=columns,
            dtype=dtypes,
            chunksize=20_000,
        ):
            labels = chunk["Label"].astype(str).to_numpy()
            features = chunk[self._feature_columns].to_numpy(dtype=np.float32)
            valid_rows = np.isfinite(features).all(axis=1)

            for label in np.unique(labels[valid_rows]):
                if label not in self.CLASSES.values():
                    continue
                rows = features[valid_rows & (labels == label)]
                if rows.size == 0:
                    continue

                sample_counts[label] = sample_counts.get(label, 0) + len(rows)
                old_rows = sample_cache.get(
                    label, np.empty((0, len(self._feature_columns)), dtype=np.float32)
                )
                old_priorities = priority_cache.get(label, np.empty(0, dtype=np.float64))
                combined_rows = np.concatenate((old_rows, rows), axis=0)
                combined_priorities = np.concatenate((old_priorities, rng.random(len(rows))))

                if len(combined_rows) > self._test_sample_cache_limit:
                    keep = np.argpartition(
                        combined_priorities, self._test_sample_cache_limit - 1
                    )[: self._test_sample_cache_limit]
                    combined_rows = combined_rows[keep]
                    combined_priorities = combined_priorities[keep]

                sample_cache[label] = combined_rows
                priority_cache[label] = combined_priorities

        if not sample_cache:
            raise ValueError(f"No usable labeled flows were found in {test_path}")

        self._test_samples_by_label = sample_cache
        self._test_sample_counts = sample_counts

    def get_test_attack_types(self) -> Dict[str, Any]:
        """Return attack labels present in the held-out test set."""
        self._load_test_sample_cache()
        attack_types = [
            name for name in self.class_names
            if name != "BENIGN" and self._test_sample_counts.get(name, 0) > 0
        ]
        return {
            "source": "data/test.csv",
            "attack_types": attack_types,
            "sample_counts": {
                name: self._test_sample_counts[name] for name in attack_types
            },
        }

    def sample_test_flows(
        self, n_samples: int = 15, attack_types: Optional[List[str]] = None
    ) -> tuple[np.ndarray, List[str], List[str]]:
        """Sample labeled held-out attack flows for a dashboard model simulation."""
        if n_samples < 1 or n_samples > self._test_sample_cache_limit:
            raise ValueError(
                f"n_samples must be between 1 and {self._test_sample_cache_limit}"
            )

        self._load_test_sample_cache()
        available = [
            name for name in self.class_names
            if name != "BENIGN" and name in self._test_samples_by_label
        ]
        selected_types = attack_types or available
        if not selected_types:
            raise ValueError("No attack classes are available in data/test.csv")

        unknown = [name for name in selected_types if name not in available]
        if unknown:
            raise ValueError(f"Attack classes are not present in data/test.csv: {unknown}")

        rng = np.random.default_rng()
        expected_labels = [selected_types[i % len(selected_types)] for i in range(n_samples)]
        rng.shuffle(expected_labels)
        samples = [
            self._test_samples_by_label[label][
                rng.integers(len(self._test_samples_by_label[label]))
            ]
            for label in expected_labels
        ]
        return np.asarray(samples, dtype=np.float32), expected_labels, selected_types
    
    def get_feature_importance(self, top_n: int = 15) -> pd.Series:
        """Get feature importance from the trained model."""
        if self._model is None:
            self.load()
        
        importance = pd.Series(
            self._model.feature_importances_,
            index=self._feature_columns
        ).nlargest(top_n).sort_values()
        
        return importance
    
    def get_model_info(self) -> dict:
        """Get information about the loaded model."""
        if self._model is None:
            self.load()
        
        return {
            "model_type": "XGBoost",
            "n_features": self._model.n_features_in_,
            "n_classes": len(self.CLASSES),
            "feature_columns": self._feature_columns,
            "classes": self.CLASSES,
            "rare_classes": self.RARE_CLASSES,
            "severity": self.SEVERITY,
            "categories": self.CATEGORIES,
            "model_path": str(settings.XGBOOST_MODEL_PATH),
            "metadata": self._metadata
        }
    
    def generate_synthetic_samples(self, n_samples: int = 10, attack_types: Optional[List[str]] = None) -> pd.DataFrame:
        """
        Generate synthetic samples for demonstration.
        Uses scaler mean/std to create realistic samples.
        """
        if self._scaler is None:
            self.load()
        
        # Base sample from scaler mean
        base_sample = self._scaler.mean_.copy().astype(np.float32)
        
        # Attack-type specific modifications (based on feature importance analysis)
        attack_modifications = {
            "DDoS": {
                "Flow Duration": 0.1,  # Very short flows
                "Total Fwd Packets": 100.0,
                "Total Backward Packets": 2.0,
                "Flow Packets/s": 10000.0,
                "Flow Bytes/s": 500000.0,
                "Fwd Packet Length Mean": 60.0,
                "Packet Length Mean": 60.0,
                "PSH Flag Count": 100.0,
                "ACK Flag Count": 100.0,
            },
            "DoS Hulk": {
                "Flow Duration": 0.5,
                "Total Fwd Packets": 50.0,
                "Total Backward Packets": 3.0,
                "Flow Packets/s": 2000.0,
                "Fwd Packet Length Mean": 500.0,
                "Packet Length Mean": 400.0,
                "Fwd Packet Length Std": 200.0,
            },
            "DoS slowloris": {
                "Flow Duration": 300.0,  # Long duration
                "Total Fwd Packets": 5.0,
                "Total Backward Packets": 4.0,
                "Flow Packets/s": 0.1,
                "Fwd IAT Mean": 60.0,
                "Fwd IAT Std": 30.0,
                "Bwd IAT Mean": 60.0,
            },
            "PortScan": {
                "Flow Duration": 0.01,
                "Total Fwd Packets": 1.0,
                "Total Backward Packets": 0.0,
                "Flow Packets/s": 100.0,
                "Fwd Packet Length Mean": 40.0,
                "Packet Length Mean": 40.0,
                "Fwd Packet Length Std": 0.0,
            },
            "FTP-Patator": {
                "Flow Duration": 10.0,
                "Total Fwd Packets": 20.0,
                "Total Backward Packets": 15.0,
                "Flow Packets/s": 3.0,
                "Fwd Packet Length Mean": 100.0,
                "Bwd Packet Length Mean": 200.0,
            },
            "SSH-Patator": {
                "Flow Duration": 15.0,
                "Total Fwd Packets": 25.0,
                "Total Backward Packets": 20.0,
                "Flow Packets/s": 2.5,
                "Fwd Packet Length Mean": 150.0,
                "Bwd Packet Length Mean": 300.0,
            },
            "Web Attack - Brute Force": {
                "Flow Duration": 5.0,
                "Total Fwd Packets": 30.0,
                "Total Backward Packets": 25.0,
                "Flow Packets/s": 10.0,
                "Fwd Packet Length Mean": 200.0,
                "Bwd Packet Length Mean": 400.0,
                "PSH Flag Count": 30.0,
            },
            "Web Attack - Sql Injection": {
                "Flow Duration": 2.0,
                "Total Fwd Packets": 10.0,
                "Total Backward Packets": 8.0,
                "Flow Packets/s": 8.0,
                "Fwd Packet Length Mean": 500.0,
                "Packet Length Mean": 450.0,
                "Fwd Packet Length Max": 1500.0,
            },
            "Web Attack - XSS": {
                "Flow Duration": 1.5,
                "Total Fwd Packets": 8.0,
                "Total Backward Packets": 6.0,
                "Flow Packets/s": 10.0,
                "Fwd Packet Length Mean": 400.0,
                "Packet Length Mean": 380.0,
                "Fwd Packet Length Max": 1400.0,
            },
            "Bot": {
                "Flow Duration": 60.0,
                "Total Fwd Packets": 15.0,
                "Total Backward Packets": 12.0,
                "Flow Packets/s": 0.5,
                "Fwd IAT Mean": 10.0,
                "Active Mean": 5.0,
                "Idle Mean": 50.0,
            },
            "Infiltration": {
                "Flow Duration": 120.0,
                "Total Fwd Packets": 40.0,
                "Total Backward Packets": 35.0,
                "Flow Packets/s": 0.6,
                "Fwd Packet Length Mean": 300.0,
                "Bwd Packet Length Mean": 500.0,
                "Active Mean": 10.0,
            },
            "Heartbleed": {
                "Flow Duration": 0.5,
                "Total Fwd Packets": 3.0,
                "Total Backward Packets": 3.0,
                "Flow Packets/s": 10.0,
                "Fwd Packet Length Mean": 200.0,
                "Bwd Packet Length Mean": 16000.0,  # Large response
            },
            "DoS GoldenEye": {
                "Flow Duration": 1.0,
                "Total Fwd Packets": 30.0,
                "Total Backward Packets": 5.0,
                "Flow Packets/s": 30.0,
                "Fwd Packet Length Mean": 100.0,
                "PSH Flag Count": 30.0,
            },
            "DoS Slowhttptest": {
                "Flow Duration": 100.0,
                "Total Fwd Packets": 10.0,
                "Total Backward Packets": 8.0,
                "Flow Packets/s": 0.15,
                "Fwd IAT Mean": 10.0,
                "Fwd IAT Std": 5.0,
            }
        }
        
        samples = []
        
        if attack_types is None:
            attack_types = list(self.CLASSES.values())[1:]  # All except BENIGN
        
        for i in range(n_samples):
            # Randomly select attack type
            attack_type = np.random.choice(attack_types)
            
            sample = base_sample.copy()
            
            if attack_type != "BENIGN" and attack_type in attack_modifications:
                mods = attack_modifications[attack_type]
                for feat_name, value in mods.items():
                    if feat_name in self._feature_columns:
                        idx = self._feature_columns.index(feat_name)
                        # Add some noise
                        sample[idx] = value * np.random.uniform(0.8, 1.2)
            else:
                # BENIGN - add small noise to base
                sample += np.random.normal(0, 0.1, size=sample.shape)
            
            samples.append(sample)
        
        return pd.DataFrame(samples, columns=self._feature_columns, dtype=np.float32)


# Global service instance
ids_service = IDSService()
