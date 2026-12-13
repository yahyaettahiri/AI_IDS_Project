"""Agent de détection CIC-IDS2017 : inférence, score et alertes par gravité."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = "xgboost.json"
MODEL_FILES = {
    "xgboost.json",
    "random_forest.joblib",
    "logistic_regression.joblib",
    "knn.joblib",
}
CONTEXT_COLUMNS = (
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
)

SEVERITY_BY_ATTACK = {
    "Heartbleed": "CRITIQUE",
    "Infiltration": "CRITIQUE",
    "Web Attack - Sql Injection": "CRITIQUE",
    "DDoS": "ÉLEVÉE",
    "DoS GoldenEye": "ÉLEVÉE",
    "DoS Hulk": "ÉLEVÉE",
    "DoS Slowhttptest": "ÉLEVÉE",
    "DoS slowloris": "ÉLEVÉE",
    "FTP-Patator": "ÉLEVÉE",
    "SSH-Patator": "ÉLEVÉE",
    "Web Attack - Brute Force": "ÉLEVÉE",
    "Web Attack - XSS": "ÉLEVÉE",
    "Bot": "MOYENNE",
    "PortScan": "MOYENNE",
}

RECOMMENDATION_BY_SEVERITY = {
    "CRITIQUE": "Isoler le flux et lancer immédiatement une investigation.",
    "ÉLEVÉE": "Alerter l’équipe de sécurité et vérifier les hôtes concernés.",
    "MOYENNE": "Surveiller la source et corréler avec les autres flux.",
    "FAIBLE": "Vérifier le flux avant toute action corrective.",
}


def _load_model(path: Path, threads: int):
    if path.suffix.lower() == ".json":
        from xgboost import XGBClassifier

        model = XGBClassifier(n_jobs=threads)
        model.load_model(path)
        return model
    return joblib.load(path)


def _normalise_columns(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    frame.columns = [str(column).strip() for column in frame.columns]
    duplicates = frame.columns[frame.columns.duplicated()].unique().tolist()
    if duplicates:
        raise ValueError(
            "Noms de colonnes dupliqués après suppression des espaces : "
            + ", ".join(duplicates)
        )
    return frame


class DetectionAgent:
    """Charge un modèle final et transforme des flux en détections exploitables."""

    def __init__(
        self,
        model_name: str = DEFAULT_MODEL,
        *,
        suspicious_threshold: float = 0.35,
        min_alert_confidence: float = 0.60,
        threads: int = 2,
    ) -> None:
        if model_name not in MODEL_FILES:
            raise ValueError(
                f"Modèle inconnu : {model_name}. Choix disponibles : "
                + ", ".join(sorted(MODEL_FILES))
            )
        if not 0 <= suspicious_threshold <= 1:
            raise ValueError("suspicious_threshold doit être compris entre 0 et 1.")
        if not 0 <= min_alert_confidence <= 1:
            raise ValueError("min_alert_confidence doit être compris entre 0 et 1.")
        if threads < 1:
            raise ValueError("threads doit être supérieur ou égal à 1.")

        self.model_name = model_name
        self.suspicious_threshold = suspicious_threshold
        self.min_alert_confidence = min_alert_confidence
        self.threads = threads

        metadata_path = ROOT / "models" / "metadata.json"
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        self.feature_columns = list(metadata["feature_columns"])
        self.class_names_by_code = metadata["classes"]

        self.scaler = joblib.load(ROOT / "data" / "scaler.pkl")
        scaler_columns = list(getattr(self.scaler, "feature_names_in_", []))
        if scaler_columns and scaler_columns != self.feature_columns:
            raise ValueError("L’ordre des colonnes du scaler ne correspond pas aux métadonnées.")

        model_path = ROOT / "models" / model_name
        self.model = _load_model(model_path, threads)
        if not hasattr(self.model, "predict_proba"):
            raise ValueError(f"Le modèle {model_name} ne fournit pas predict_proba().")
        if int(getattr(self.model, "n_features_in_", -1)) != len(self.feature_columns):
            raise ValueError("Le nombre de caractéristiques du modèle ne correspond pas aux métadonnées.")

        self.model_codes = [int(code) for code in self.model.classes_]
        try:
            self.class_names = [self.class_names_by_code[str(code)] for code in self.model_codes]
        except KeyError as error:
            raise ValueError(f"Code de classe absent des métadonnées : {error.args[0]}") from error
        if "BENIGN" not in self.class_names:
            raise ValueError("La classe BENIGN est absente du modèle.")
        self.benign_index = self.class_names.index("BENIGN")
        self.attack_indices = np.asarray(
            [index for index, name in enumerate(self.class_names) if name != "BENIGN"],
            dtype=np.int64,
        )

    @staticmethod
    def _severity(attack_type: str) -> str:
        return SEVERITY_BY_ATTACK.get(attack_type, "MOYENNE")

    def predict_batch(
        self,
        flows: pd.DataFrame,
        *,
        row_numbers: np.ndarray | None = None,
        already_scaled: bool = False,
    ) -> pd.DataFrame:
        """Retourne une ligne de verdict par flux, y compris pour les entrées invalides."""
        flows = _normalise_columns(flows)
        missing = [column for column in self.feature_columns if column not in flows.columns]
        if missing:
            raise ValueError("Caractéristiques absentes : " + ", ".join(missing))

        row_count = len(flows)
        if row_numbers is None:
            row_numbers = np.arange(1, row_count + 1, dtype=np.int64)
        if len(row_numbers) != row_count:
            raise ValueError("row_numbers doit avoir une valeur par flux.")

        output = pd.DataFrame({"row_number": row_numbers})
        context_columns = [column for column in CONTEXT_COLUMNS if column in flows.columns]
        for column in context_columns:
            output[column] = flows[column].reset_index(drop=True)

        feature_frame = flows.loc[:, self.feature_columns].apply(pd.to_numeric, errors="coerce")
        feature_values = feature_frame.to_numpy(dtype=np.float64)
        valid = np.isfinite(feature_values).all(axis=1)
        output["predicted_label"] = "UNKNOWN"
        output["verdict"] = "ENTRÉE_INVALIDE"
        output["confidence"] = np.nan
        output["confidence_level"] = "N/A"
        output["attack_probability"] = np.nan
        output["attack_type"] = ""
        output["attack_candidate_confidence"] = np.nan
        output["severity"] = "N/A"
        output["alert_status"] = "ENTRÉE_INVALIDE"
        output["recommendation"] = "Corriger les caractéristiques manquantes ou non numériques."
        output["top_predictions"] = ""
        output["input_error"] = "Valeur manquante, non numérique ou infinie."

        valid_positions = np.flatnonzero(valid)
        if valid_positions.size:
            valid_features = feature_frame.iloc[valid_positions].astype(np.float32)
            if already_scaled:
                model_input = valid_features.to_numpy(dtype=np.float32, copy=False)
            else:
                model_input = self.scaler.transform(valid_features).astype(np.float32, copy=False)

            finite_after_scaling = np.isfinite(model_input).all(axis=1)
            if not finite_after_scaling.all():
                invalid_positions = valid_positions[~finite_after_scaling]
                output.loc[invalid_positions, "input_error"] = "Valeur non finie après standardisation."
                valid_positions = valid_positions[finite_after_scaling]
                model_input = model_input[finite_after_scaling]

            if valid_positions.size:
                with threadpool_limits(limits=self.threads):
                    probabilities = np.asarray(self.model.predict_proba(model_input), dtype=np.float64)
                if probabilities.shape != (len(valid_positions), len(self.class_names)):
                    raise ValueError("La forme des probabilités renvoyées par le modèle est inattendue.")
                if not np.isfinite(probabilities).all():
                    raise ValueError("Le modèle a renvoyé des probabilités non finies.")

                predicted_indices = probabilities.argmax(axis=1)
                predictions = np.asarray(self.class_names, dtype=object)[predicted_indices]
                confidence = probabilities[np.arange(len(probabilities)), predicted_indices]
                attack_probability = 1.0 - probabilities[:, self.benign_index]
                attack_submatrix = probabilities[:, self.attack_indices]
                best_attack_positions = attack_submatrix.argmax(axis=1)
                best_attack_indices = self.attack_indices[best_attack_positions]
                best_attack_names = np.asarray(self.class_names, dtype=object)[best_attack_indices]
                best_attack_confidence = probabilities[
                    np.arange(len(probabilities)), best_attack_indices
                ]
                top_count = min(3, len(self.class_names))
                top_indices = np.argsort(probabilities, axis=1)[:, -top_count:][:, ::-1]
                top_predictions = [
                    json.dumps(
                        [
                            {
                                "classe": self.class_names[index],
                                "probabilite": round(float(probabilities[row, index]), 4),
                            }
                            for index in indices
                        ],
                        ensure_ascii=False,
                    )
                    for row, indices in enumerate(top_indices)
                ]

                output.loc[valid_positions, "predicted_label"] = predictions
                output.loc[valid_positions, "confidence"] = np.round(confidence, 6)
                output.loc[valid_positions, "confidence_level"] = np.where(
                    confidence >= 0.80,
                    "ÉLEVÉE",
                    np.where(confidence >= 0.60, "MOYENNE", "FAIBLE"),
                )
                output.loc[valid_positions, "attack_probability"] = np.round(attack_probability, 6)
                output.loc[valid_positions, "attack_candidate_confidence"] = np.round(
                    best_attack_confidence, 6
                )
                output.loc[valid_positions, "top_predictions"] = top_predictions
                output.loc[valid_positions, "input_error"] = ""

                for local_index, output_position in enumerate(valid_positions):
                    predicted_label = str(predictions[local_index])
                    if predicted_label != "BENIGN":
                        attack_type = predicted_label
                        verdict = "MALVEILLANT"
                        alert_status = (
                            "ALERTE"
                            if confidence[local_index] >= self.min_alert_confidence
                            else "À_VÉRIFIER"
                        )
                    elif attack_probability[local_index] >= self.suspicious_threshold:
                        attack_type = str(best_attack_names[local_index])
                        verdict = "SUSPECT"
                        alert_status = "SUSPICION"
                    else:
                        attack_type = ""
                        verdict = "NORMAL"
                        alert_status = "AUCUNE"

                    severity = self._severity(attack_type) if attack_type else "AUCUNE"
                    recommendation = (
                        RECOMMENDATION_BY_SEVERITY.get(severity, "Vérifier le flux détecté.")
                        if attack_type
                        else "Aucune action requise."
                    )
                    output.loc[output_position, "verdict"] = verdict
                    output.loc[output_position, "attack_type"] = attack_type
                    output.loc[output_position, "severity"] = severity
                    output.loc[output_position, "alert_status"] = alert_status
                    output.loc[output_position, "recommendation"] = recommendation

        return output

    def detect_csv(
        self,
        input_path: Path,
        output_path: Path,
        *,
        batch_size: int = 8192,
        already_scaled: bool = False,
    ) -> dict[str, object]:
        """Traite un CSV par lots et écrit les détections sans charger tout le fichier."""
        input_path = input_path.resolve()
        output_path = output_path.resolve()
        if input_path == output_path:
            raise ValueError("Le fichier de sortie ne peut pas remplacer le fichier d’entrée.")
        if batch_size < 1:
            raise ValueError("batch_size doit être supérieur ou égal à 1.")

        header = pd.read_csv(input_path, nrows=0)
        header = _normalise_columns(header)
        missing = [column for column in self.feature_columns if column not in header.columns]
        if missing:
            raise ValueError("Caractéristiques absentes dans le CSV : " + ", ".join(missing))

        output_path.parent.mkdir(parents=True, exist_ok=True)
        totals: Counter[str] = Counter()
        total_rows = 0
        first_batch = True
        for chunk in pd.read_csv(input_path, chunksize=batch_size, low_memory=False):
            start = total_rows + 1
            row_numbers = np.arange(start, start + len(chunk), dtype=np.int64)
            detections = self.predict_batch(
                chunk,
                row_numbers=row_numbers,
                already_scaled=already_scaled,
            )
            detections.to_csv(
                output_path,
                mode="w" if first_batch else "a",
                header=first_batch,
                index=False,
                encoding="utf-8-sig",
            )
            first_batch = False
            total_rows += len(chunk)
            totals.update(detections["alert_status"].value_counts().to_dict())
            totals.update({f"gravite:{name}": count for name, count in detections["severity"].value_counts().items()})

        if first_batch:
            empty = self.predict_batch(header.iloc[:0], row_numbers=np.asarray([], dtype=np.int64))
            empty.to_csv(output_path, index=False, encoding="utf-8-sig")

        return {
            "modele": self.model_name,
            "flux_analyses": total_rows,
            "alertes": totals["ALERTE"],
            "a_verifier": totals["À_VÉRIFIER"] + totals["SUSPICION"],
            "normaux": totals["AUCUNE"],
            "entrees_invalides": totals["ENTRÉE_INVALIDE"],
            "gravites": {
                level: totals[f"gravite:{level}"]
                for level in ("CRITIQUE", "ÉLEVÉE", "MOYENNE", "AUCUNE", "N/A")
                if totals[f"gravite:{level}"]
            },
            "sortie": str(output_path),
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Détecter les attaques CIC-IDS2017 et produire un rapport d’alertes CSV."
    )
    parser.add_argument("input_csv", type=Path, help="CSV CICFlowMeter avec les caractéristiques du modèle.")
    parser.add_argument("--output", type=Path, help="CSV de sortie (par défaut dans reports/detection_alerts/).")
    parser.add_argument("--model", choices=sorted(MODEL_FILES), default=DEFAULT_MODEL)
    parser.add_argument(
        "--already-scaled",
        action="store_true",
        help="Indiquer que les caractéristiques du CSV sont déjà standardisées avec le scaler du projet.",
    )
    parser.add_argument("--batch-size", type=int, default=8192)
    parser.add_argument(
        "--suspicious-threshold",
        type=float,
        default=0.35,
        help="Seuil de probabilité cumulée des classes d’attaque pour signaler une suspicion.",
    )
    parser.add_argument(
        "--min-alert-confidence",
        type=float,
        default=0.60,
        help="Confiance minimale pour classer une prédiction d’attaque comme ALERTE plutôt que À_VÉRIFIER.",
    )
    parser.add_argument("--threads", type=int, default=2)
    args = parser.parse_args()

    output_path = args.output or (
        ROOT / "reports" / "detection_alerts" / f"{args.input_csv.stem}_detections.csv"
    )
    try:
        agent = DetectionAgent(
            model_name=args.model,
            suspicious_threshold=args.suspicious_threshold,
            min_alert_confidence=args.min_alert_confidence,
            threads=args.threads,
        )
        summary = agent.detect_csv(
            args.input_csv,
            output_path,
            batch_size=args.batch_size,
            already_scaled=args.already_scaled,
        )
    except (FileNotFoundError, ValueError, pd.errors.ParserError) as error:
        parser.error(str(error))

    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
