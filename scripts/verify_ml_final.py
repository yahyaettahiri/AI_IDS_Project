import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from PIL import Image
from threadpoolctl import threadpool_limits
from xgboost import XGBClassifier


ROOT = Path(__file__).resolve().parents[1]
MODELS = {
    "KNN": (50_000, "knn.joblib"),
    "Régression logistique": (300_000, "logistic_regression.joblib"),
    "Random Forest": (300_000, "random_forest.joblib"),
    "XGBoost": (300_000, "xgboost.json"),
}
SUPPORT = [
    418_991, 390, 25_603, 2_057, 34_569, 1_046, 1_077, 1_186,
    2, 7, 18_139, 644, 294, 4, 130,
]
PLOTS = {
    "confusion_matrix_knn.png", "confusion_matrix_lr.png",
    "confusion_matrix_rf.png", "confusion_matrix_xgb.png", "models_comparison.png",
    "training_time_comparison.png", "prediction_time_comparison.png",
    "random_forest_feature_importance.png", "xgboost_feature_importance.png",
    "recall_by_class.png",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_reports(reports, metadata, classes):
    results = pd.read_csv(reports / "results.csv").set_index("model")
    detailed = pd.read_csv(reports / "classification_reports.csv")
    assert set(results.index) == set(MODELS) and len(results) == 4
    assert set(results["mode"]) == {"final"} and len(detailed) == 60
    for name, (train_rows, _) in MODELS.items():
        row = results.loc[name]
        assert row["train_rows"] == train_rows and row["test_rows"] == sum(SUPPORT)
        by_class = detailed[detailed["model"] == name].set_index("classe").loc[classes]
        np.testing.assert_array_equal(by_class["support"], SUPPORT)
        for metric, column in (("precision", "precision"), ("recall", "recall"), ("f1", "f1-score")):
            values = by_class[column]
            np.testing.assert_allclose(row[f"{metric}_macro"], values.mean(), atol=1e-12, rtol=0)
            np.testing.assert_allclose(
                row[f"{metric}_weighted"], np.average(values, weights=SUPPORT), atol=1e-12, rtol=0
            )
        np.testing.assert_allclose(row["accuracy"], row["recall_weighted"], atol=1e-12, rtol=0)
        np.testing.assert_allclose(
            row["recall_rare_macro"], by_class.loc[metadata["rare_classes"], "recall"].mean(),
            atol=1e-12, rtol=0,
        )
    for filename in sorted(PLOTS):
        with Image.open(reports / filename) as image:
            assert image.format == "PNG"
            image.verify()
    print("Rapports finaux : contrôles des métriques, des supports et de dix PNG réussis.")


def verify_bundle(root):
    model_dir, data_dir = root / "models", root / "data"
    metadata = read_json(model_dir / "metadata.json")
    columns = metadata["feature_columns"]
    classes = [metadata["classes"][str(code)] for code in range(15)]
    assert metadata["mode"] == "final" and metadata["test_rows"] == sum(SUPPORT)
    assert set(metadata["models"]) == set(MODELS) and len(columns) == 63

    for filename in ("feature_columns.pkl", "label_encoder.pkl", "scaler.pkl"):
        assert sha256(data_dir / filename) == metadata["input_sha256"][filename]
    assert list(joblib.load(data_dir / "feature_columns.pkl")) == columns
    assert list(joblib.load(data_dir / "label_encoder.pkl").classes_) == classes
    scaler = joblib.load(data_dir / "scaler.pkl")
    assert list(scaler.feature_names_in_) == columns

    test = data_dir / "test.csv"
    if test.is_file():
        flows = pd.read_csv(test, nrows=64, usecols=columns, dtype="float32")
        X = flows[columns].to_numpy()
        assert X.shape == (64, len(columns))
        print("Inférence vérifiée sur 64 flux du test.")
    else:
        probe = pd.DataFrame([scaler.mean_], columns=columns)
        X = scaler.transform(probe).astype(np.float32)
        print("test.csv absent. Inférence vérifiée avec une entrée synthétique.")
    assert np.isfinite(X).all()

    without_checkpoints = []
    with threadpool_limits(limits=2):
        for name, (train_rows, filename) in MODELS.items():
            info = metadata["models"][name]
            assert info["file"] == filename and info["train_rows"] == train_rows
            path = model_dir / filename
            checkpoint_path = path.with_suffix(".checkpoint.json")
            if checkpoint_path.is_file():
                checkpoint = read_json(checkpoint_path)
                assert checkpoint["config"]["mode"] == "final"
                assert checkpoint["config"]["train_rows"] == train_rows
                assert checkpoint["config"]["inputs"] == metadata["input_sha256"]
                assert sha256(path) == checkpoint["model_sha256"]
            else:
                without_checkpoints.append(filename)

            if path.suffix == ".json":
                model = XGBClassifier(n_jobs=2)
                model.load_model(path)
            else:
                model = joblib.load(path)
            assert model.n_features_in_ == len(columns)
            np.testing.assert_array_equal(model.classes_, np.arange(len(classes)))
            predictions = model.predict(X)
            assert predictions.shape == (len(X),)
            assert set(map(str, predictions)).issubset(metadata["classes"])
            print(f"{name} : {len(predictions)} prédiction(s) valide(s).")
            del model
    if without_checkpoints:
        print("Empreinte de modèle non vérifiable sans point de reprise pour " + ", ".join(without_checkpoints))

    reports = root / "reports/machine_learning"
    if reports.is_dir():
        verify_reports(reports, metadata, classes)
    else:
        print("Rapports finaux absents du dossier fourni.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vérifier les modèles finaux sans les réentraîner.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Racine du dépôt ou de l'archive extraite.")
    verify_bundle(parser.parse_args().root.resolve())
