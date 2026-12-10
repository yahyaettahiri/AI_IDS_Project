"""
XGBoost Model Interface for IDS (Intrusion Detection System)

This module provides a clean interface to load and use the trained XGBoost model
for network intrusion detection on CIC-IDS2017 data.
"""

import json
import warnings
from pathlib import Path
from typing import List, Optional, Union

import joblib
import numpy as np
import pandas as pd
from xgboost import XGBClassifier


class IDSXGBoostInterface:
    """
    Interface for the trained XGBoost intrusion detection model.
    
    The model expects 63 standardized network flow features and predicts
    among 15 classes: BENIGN + 14 attack types.
    """
    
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
    
    def __init__(
        self,
        model_path: Optional[Union[str, Path]] = None,
        scaler_path: Optional[Union[str, Path]] = None,
        encoder_path: Optional[Union[str, Path]] = None,
        features_path: Optional[Union[str, Path]] = None,
        metadata_path: Optional[Union[str, Path]] = None,
        auto_load: bool = True
    ):
        """
        Initialize the IDS XGBoost interface.
        
        Args:
            model_path: Path to the XGBoost model file (xgboost.json)
            scaler_path: Path to the StandardScaler pickle (scaler.pkl)
            encoder_path: Path to the LabelEncoder pickle (label_encoder.pkl)
            features_path: Path to the feature columns pickle (feature_columns.pkl)
            metadata_path: Path to metadata.json
            auto_load: Whether to load the model and preprocessors immediately
        """
        self._model: Optional[XGBClassifier] = None
        self._scaler = None
        self._encoder = None
        self._feature_columns: Optional[List[str]] = None
        self._metadata: Optional[dict] = None
        
        # Default paths relative to project root
        project_root = Path(__file__).resolve().parents[1]
        self._model_path = Path(model_path) if model_path else project_root / "models" / "xgboost.json"
        self._scaler_path = Path(scaler_path) if scaler_path else project_root / "data" / "scaler.pkl"
        self._encoder_path = Path(encoder_path) if encoder_path else project_root / "data" / "label_encoder.pkl"
        self._features_path = Path(features_path) if features_path else project_root / "data" / "feature_columns.pkl"
        self._metadata_path = Path(metadata_path) if metadata_path else project_root / "models" / "metadata.json"
        
        if auto_load:
            self.load()
    
    def load(self) -> "IDSXGBoostInterface":
        """
        Load the model, scaler, encoder, feature columns, and metadata.
        
        Returns:
            Self for method chaining
            
        Raises:
            FileNotFoundError: If any required file is missing
            ValueError: If loaded artifacts are inconsistent
        """
        # Load metadata first to validate paths
        if self._metadata_path.is_file():
            with open(self._metadata_path, "r", encoding="utf-8") as f:
                self._metadata = json.load(f)
        
        # Load feature columns
        self._feature_columns = list(joblib.load(self._features_path))
        
        # Load label encoder
        self._encoder = joblib.load(self._encoder_path)
        
        # Load scaler
        self._scaler = joblib.load(self._scaler_path)
        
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
        self._model.load_model(self._model_path)
        
        # Validate model
        if self._model.n_features_in_ != len(self._feature_columns):
            raise ValueError(
                f"Model expects {self._model.n_features_in_} features, "
                f"but feature_columns has {len(self._feature_columns)}"
            )
        
        return self
    
    @property
    def feature_columns(self) -> List[str]:
        """Get the list of required feature columns in order."""
        if self._feature_columns is None:
            self.load()
        return self._feature_columns
    
    @property
    def class_names(self) -> List[str]:
        """Get the list of class names in order (0-14)."""
        return [self.CLASSES[i] for i in range(len(self.CLASSES))]
    
    @property
    def is_loaded(self) -> bool:
        """Check if model and preprocessors are loaded."""
        return self._model is not None
    
    def preprocess(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> np.ndarray:
        """
        Preprocess input data for prediction.
        
        Args:
            data: Input data as DataFrame (with feature columns), numpy array, or list of lists
            
        Returns:
            Standardized feature matrix ready for prediction (n_samples, n_features)
        """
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
            # Ensure columns are in correct order
            missing = set(self._feature_columns) - set(data.columns)
            if missing:
                raise ValueError(f"Missing required columns: {missing}")
            df = data[self._feature_columns].astype(np.float32)
        else:
            raise TypeError(f"Unsupported input type: {type(data)}")
        
        # Check for non-finite values
        if not np.isfinite(df.values).all():
            raise ValueError("Input contains non-finite values (NaN or Inf)")
        
        # Apply scaler (data should already be standardized if from the same pipeline)
        # But we apply scaler to ensure consistency
        X_scaled = self._scaler.transform(df.values).astype(np.float32)
        
        return X_scaled
    
    def predict(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> np.ndarray:
        """
        Predict class labels for input data.
        
        Args:
            data: Input data (DataFrame, numpy array, or list of lists)
            
        Returns:
            Array of predicted class indices (0-14)
        """
        if self._model is None:
            self.load()
        
        X = self.preprocess(data)
        return self._model.predict(X)
    
    def predict_proba(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> np.ndarray:
        """
        Predict class probabilities for input data.
        
        Args:
            data: Input data (DataFrame, numpy array, or list of lists)
            
        Returns:
            Array of shape (n_samples, n_classes) with class probabilities
        """
        if self._model is None:
            self.load()
        
        X = self.preprocess(data)
        return self._model.predict_proba(X)
    
    def predict_labels(self, data: Union[pd.DataFrame, np.ndarray, List[List[float]]]) -> List[str]:
        """
        Predict human-readable class labels for input data.
        
        Args:
            data: Input data (DataFrame, numpy array, or list of lists)
            
        Returns:
            List of predicted class names
        """
        predictions = self.predict(data)
        return [self.CLASSES[int(pred)] for pred in predictions]
    
    def predict_with_details(
        self, 
        data: Union[pd.DataFrame, np.ndarray, List[List[float]]],
        top_k: int = 3
    ) -> List[dict]:
        """
        Predict with detailed results including probabilities.
        
        Args:
            data: Input data (DataFrame, numpy array, or list of lists)
            top_k: Number of top predictions to include
            
        Returns:
            List of dicts with prediction details
        """
        if self._model is None:
            self.load()
        
        X = self.preprocess(data)
        probabilities = self._model.predict_proba(X)
        predictions = self._model.predict(X)
        
        results = []
        for i, (pred, probs) in enumerate(zip(predictions, probabilities)):
            pred_idx = int(pred)
            # Get top-k classes by probability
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
                "is_rare_class": self.CLASSES[pred_idx] in self.RARE_CLASSES
            })
        
        return results
    
    def batch_predict_from_csv(
        self,
        csv_path: Union[str, Path],
        output_path: Optional[Union[str, Path]] = None,
        chunk_size: int = 8192,
        include_probabilities: bool = False
    ) -> pd.DataFrame:
        """
        Predict on a CSV file in chunks (memory efficient).
        
        Args:
            csv_path: Path to input CSV with feature columns
            output_path: Optional path to save predictions CSV
            chunk_size: Number of rows per chunk
            include_probabilities: Whether to include class probabilities
            
        Returns:
            DataFrame with predictions (and optionally probabilities)
        """
        if self._model is None:
            self.load()
        
        csv_path = Path(csv_path)
        if not csv_path.is_file():
            raise FileNotFoundError(f"CSV file not found: {csv_path}")
        
        results = []
        
        for chunk in pd.read_csv(
            csv_path,
            usecols=self._feature_columns,
            dtype="float32",
            chunksize=chunk_size
        ):
            X = self._scaler.transform(chunk.values).astype(np.float32)
            preds = self._model.predict(X)
            
            chunk_results = pd.DataFrame({
                "predicted_class_id": preds,
                "predicted_class_name": [self.CLASSES[int(p)] for p in preds],
                "is_attack": preds != 0
            })
            
            if include_probabilities:
                probs = self._model.predict_proba(X)
                for class_id, class_name in self.CLASSES.items():
                    chunk_results[f"prob_{class_name}"] = probs[:, class_id]
            
            results.append(chunk_results)
        
        final_results = pd.concat(results, ignore_index=True)
        
        if output_path:
            final_results.to_csv(output_path, index=False)
            print(f"Predictions saved to {output_path}")
        
        return final_results
    
    def get_feature_importance(self, top_n: int = 15) -> pd.Series:
        """
        Get feature importance from the trained model.
        
        Args:
            top_n: Number of top features to return
            
        Returns:
            Series with feature names and importance scores
        """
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
            "model_path": str(self._model_path),
            "metadata": self._metadata
        }


def create_interface(
    model_dir: Optional[Union[str, Path]] = None,
    data_dir: Optional[Union[str, Path]] = None
) -> IDSXGBoostInterface:
    """
    Factory function to create an IDS XGBoost interface with custom paths.
    
    Args:
        model_dir: Directory containing xgboost.json and metadata.json
        data_dir: Directory containing scaler.pkl, label_encoder.pkl, feature_columns.pkl
        
    Returns:
        Configured IDSXGBoostInterface instance
    """
    project_root = Path(__file__).resolve().parents[1]
    
    model_dir = Path(model_dir) if model_dir else project_root / "models"
    data_dir = Path(data_dir) if data_dir else project_root / "data"
    
    return IDSXGBoostInterface(
        model_path=model_dir / "xgboost.json",
        scaler_path=data_dir / "scaler.pkl",
        encoder_path=data_dir / "label_encoder.pkl",
        features_path=data_dir / "feature_columns.pkl",
        metadata_path=model_dir / "metadata.json"
    )


# Convenience function for quick predictions
def quick_predict(
    data: Union[pd.DataFrame, np.ndarray, List[List[float]]],
    model_dir: Optional[Union[str, Path]] = None,
    data_dir: Optional[Union[str, Path]] = None
) -> List[str]:
    """
    Quick prediction function for simple use cases.
    
    Args:
        data: Input data
        model_dir: Custom model directory
        data_dir: Custom data directory
        
    Returns:
        List of predicted class names
    """
    interface = create_interface(model_dir, data_dir)
    return interface.predict_labels(data)


if __name__ == "__main__":
    # Demo usage
    print("IDS XGBoost Interface - Demo")
    print("=" * 50)
    
    try:
        # Create and load interface
        ids = create_interface()
        ids.load()
        
        # Show model info
        info = ids.get_model_info()
        print(f"\nModel loaded: {info['model_type']}")
        print(f"Features: {info['n_features']}")
        print(f"Classes: {info['n_classes']}")
        print(f"\nClass mapping:")
        for idx, name in info['classes'].items():
            marker = " [RARE]" if name in info['rare_classes'] else ""
            print(f"  {idx}: {name}{marker}")
        
        # Show feature importance
        print(f"\nTop 10 Feature Importance:")
        importance = ids.get_feature_importance(top_n=10)
        for feat, score in importance.items():
            print(f"  {feat}: {score:.4f}")
        
        # Test with a sample from test.csv if available
        project_root = Path(__file__).resolve().parents[1]
        test_file = project_root / "data" / "test.csv"
        if test_file.is_file():
            print(f"\nTesting with first 5 rows from {test_file}...")
            sample = pd.read_csv(test_file, nrows=5, usecols=ids.feature_columns, dtype="float32")
            predictions = ids.predict_with_details(sample)
            
            for pred in predictions:
                status = "[ATTACK]" if pred["is_attack"] else "[BENIGN]"
                rare = " [RARE]" if pred["is_rare_class"] else ""
                print(f"  Sample {pred['sample_index']}: {pred['predicted_class_name']} "
                      f"(confidence: {pred['confidence']:.2%}) {status}{rare}")
        
        print("\n[OK] Interface working correctly!")
        
    except Exception as e:
        print(f"\n[ERROR] Error: {e}")
        import traceback
        traceback.print_exc()