import argparse
import ctypes
import hashlib
import json
import threading
from collections import Counter
from pathlib import Path
from time import perf_counter

import psutil

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
MODELS = ROOT / "models"
REPORTS = ROOT / "reports/machine_learning"

class PerformanceInformation(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_ulong)] + [
        (name, ctypes.c_size_t)
        for name in ("CommitTotal", "CommitLimit", "CommitPeak", "PhysicalTotal",
                     "PhysicalAvailable", "SystemCache", "KernelTotal", "KernelPaged",
                     "KernelNonpaged", "PageSize")
    ] + [(name, ctypes.c_ulong) for name in ("HandleCount", "ProcessCount", "ThreadCount")]

get_performance = ctypes.WinDLL("psapi", use_last_error=True).GetPerformanceInfo
get_performance.argtypes = [ctypes.POINTER(PerformanceInformation), ctypes.c_ulong]
get_performance.restype = ctypes.c_int
process = psutil.Process()
samples = []
monitor_errors = []
stop = threading.Event()
phase = "audit"
start = perf_counter()

def monitor():
    last = -30
    while not stop.is_set():
        try:
            info = PerformanceInformation()
            if not get_performance(ctypes.byref(info), ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            scale = info.PageSize / 2**20
            memory = process.memory_info()
            now = perf_counter() - start
            row = {
                "seconds": round(now, 2), "phase": phase,
                "rss_mib": round(memory.rss / 2**20, 1),
                "private_mib": round(memory.private / 2**20, 1),
                "free_ram_mib": round(info.PhysicalAvailable * scale, 1),
                "commit_headroom_mib": round((info.CommitLimit - info.CommitTotal) * scale, 1),
            }
            samples.append(row)
            if now - last >= 30:
                print(f"[{now:.0f} s] {phase} | mémoire résidente {row['rss_mib']:.0f} Mio | "
                      f"RAM libre {row['free_ram_mib']:.0f} Mio | marge engagée "
                      f"{row['commit_headroom_mib']:.0f} Mio", flush=True)
                last = now
        except (OSError, psutil.Error) as error:
            monitor_errors.append(str(error))
        stop.wait(2)

def rows(filename, feature_columns, digest=None):
    with (DATA / filename).open("rb") as stream:
        header = next(stream)
        if digest is not None:
            digest.update(header)
        expected_header = [*feature_columns, "Label", "Label_encoded"]
        if header.decode("utf-8-sig").rstrip("\r\n").split(",") != expected_header:
            raise ValueError(f"En-tête incompatible : {filename}")
        for line in stream:
            if digest is not None:
                digest.update(line)
            yield line.rstrip(b"\r\n").rsplit(b",", 2)

def fingerprint(features):
    return hashlib.blake2b(features, digest_size=16).digest()

def exact_overlap(metadata):
    global phase
    phase = "indexation du train complet"
    train_digest = hashlib.sha256()
    index = set()
    count_train = 0
    feature_columns = metadata["feature_columns"]
    for features, _, _ in rows("train.csv", feature_columns, train_digest):
        index.add(fingerprint(features))
        count_train += 1
    assert count_train == metadata["csv_train_rows"]
    assert train_digest.hexdigest() == metadata["input_sha256"]["train.csv"]

    phase = "repérage des correspondances du test"
    test_digest = hashlib.sha256()
    counts = Counter()
    candidates = {}
    for position, (features, _, target) in enumerate(rows("test.csv", feature_columns, test_digest)):
        target = int(target)
        counts[target] += 1
        if fingerprint(features) in index:
            candidates.setdefault(features, []).append((position, target))
    assert sum(counts.values()) == metadata["csv_test_rows"]
    assert test_digest.hexdigest() == metadata["input_sha256"]["test.csv"]
    del index

    phase = "vérification des correspondances octet par octet"
    matched = []
    for features, _, _ in rows("train.csv", feature_columns):
        positions = candidates.pop(features, None)
        if positions:
            matched.extend(positions)
        if not candidates:
            break
    matched.sort()
    assert len(matched) == 7_603, f"{len(matched)} lignes exclues"
    assert sum(counts.values()) - len(matched) == 496_536
    print(f"Masque vérifié : {len(matched):,} lignes exclues, 496 536 conservées.", flush=True)
    return matched, counts

def run(metadata, output):
    global phase
    matched, full_counts = exact_overlap(metadata)

    phase = "chargement en blocs du test"
    import gc
    import joblib
    import numpy as np
    import pandas as pd
    from sklearn.metrics import classification_report, confusion_matrix
    from threadpoolctl import threadpool_limits
    from xgboost import XGBClassifier

    classes = np.arange(len(metadata["classes"]), dtype=np.int16)
    names = [metadata["classes"][str(code)] for code in classes]
    features = metadata["feature_columns"]
    total = metadata["csv_test_rows"]
    positions, excluded_targets = np.asarray(matched, dtype=np.int64).T
    keep = np.ones(total, dtype=bool)
    keep[positions] = False
    assert np.count_nonzero(keep) == 496_536

    X = np.empty((total, len(features)), dtype=np.float32)
    y = np.empty(total, dtype=np.int16)
    dtypes = dict.fromkeys(features, "float32") | {"Label_encoded": "int16"}
    start_row = 0
    for block in pd.read_csv(DATA / "test.csv", usecols=list(dtypes), dtype=dtypes, chunksize=25_000):
        stop_row = start_row + len(block)
        y[start_row:stop_row] = block.pop("Label_encoded").to_numpy()
        values = block.to_numpy(copy=False)
        assert np.isfinite(values).all()
        X[start_row:stop_row] = values
        start_row = stop_row
    assert start_row == total
    np.testing.assert_array_equal(y[positions], excluded_targets)
    np.testing.assert_array_equal(np.bincount(y, minlength=len(classes)), [full_counts[c] for c in classes])
    y_clean = y[keep]

    metrics = ("accuracy", "precision_macro", "recall_macro", "f1_macro", "f1_weighted", "recall_rare_macro")
    rare = metadata["rare_classes"]
    original = pd.read_csv(REPORTS / "results.csv").set_index("model")
    original_class = pd.read_csv(REPORTS / "classification_reports.csv").set_index(["model", "classe"])
    assert original["test_rows"].eq(total).all()
    assert set(original.index) == set(metadata["models"])
    filtered, detailed, comparison, excluded_diag = [], [], [], []

    def summarize(report):
        return {
            "accuracy": report["accuracy"],
            "precision_macro": report["macro avg"]["precision"],
            "recall_macro": report["macro avg"]["recall"],
            "f1_macro": report["macro avg"]["f1-score"],
            "f1_weighted": report["weighted avg"]["f1-score"],
            "recall_rare_macro": np.mean([report[label]["recall"] for label in rare]),
        }

    with threadpool_limits(limits=2):
        for name, settings in metadata["models"].items():
            phase = "prédiction " + name
            model_path = MODELS / settings["file"]
            checkpoint_path = model_path.with_suffix(".checkpoint.json")
            if checkpoint_path.is_file():
                checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                with model_path.open("rb") as stream:
                    assert hashlib.file_digest(stream, "sha256").hexdigest() == checkpoint["model_sha256"]
                assert checkpoint["config"]["mode"] == "final"
            if model_path.suffix == ".json":
                model = XGBClassifier(n_jobs=2)
                model.load_model(model_path)
            else:
                model = joblib.load(model_path)
            assert model.n_features_in_ == len(features)
            np.testing.assert_array_equal(model.classes_, classes)
            predictions = np.empty_like(y)
            started = perf_counter()
            for first in range(0, total, 8192):
                batch = slice(first, first + 8192)
                predictions[batch] = model.predict(X[batch])
            duration = perf_counter() - started
            del model
            gc.collect()

            full_report = classification_report(
                y, predictions, labels=classes, target_names=names, output_dict=True, zero_division=0
            )
            full_metrics = summarize(full_report)
            np.testing.assert_allclose(
                [full_metrics[key] for key in metrics], original.loc[name, list(metrics)].astype(float),
                rtol=0, atol=1e-12,
            )
            for label in names:
                row = full_report[label]
                np.testing.assert_allclose(
                    [row[key] for key in ("precision", "recall", "f1-score", "support")],
                    original_class.loc[(name, label), ["precision", "recall", "f1-score", "support"]].astype(float),
                    rtol=0, atol=1e-12,
                )

            cleaned_predictions = predictions[keep]
            report = classification_report(y_clean, cleaned_predictions, labels=classes,
                                           target_names=names, output_dict=True, zero_division=0)
            scores = summarize(report)
            filtered.append({"model": name, "test_rows": int(keep.sum()), **scores})
            detailed.extend({
                "model": name, "classe": label, **report[label],
                "support": int(report[label]["support"]), "rare": label in rare,
            } for label in names)
            comparison.extend({
                "model": name, "metric": key, "test_complet": full_metrics[key],
                "sans_chevauchement": scores[key],
                "delta_points_pourcentage": (scores[key] - full_metrics[key]) * 100,
            } for key in metrics)
            excluded_correct = np.count_nonzero(y[~keep] == predictions[~keep])
            retained_correct = np.count_nonzero(y_clean == cleaned_predictions)
            assert excluded_correct + retained_correct == np.count_nonzero(y == predictions)
            excluded_diag.append({
                "model": name, "lignes_exclues": len(positions),
                "exclues_bien_classees": int(excluded_correct),
                "accuracy_exclues": excluded_correct / len(positions),
                "lignes_conservees": len(y_clean),
                "conservees_bien_classees": int(retained_correct),
            })
            matrix = confusion_matrix(y_clean, cleaned_predictions, labels=classes)
            assert matrix.sum() == 496_536
            np.testing.assert_array_equal(matrix.sum(axis=1), np.bincount(y_clean, minlength=len(classes)))
            print(f"{name} : prédictions terminées en {duration:.2f} s, référence complète reproduite.", flush=True)
    del X
    phase = "exports complémentaires"
    output.mkdir(parents=True, exist_ok=False)
    pd.DataFrame(filtered).to_csv(output / "results.csv", index=False)
    pd.DataFrame(comparison).to_csv(output / "comparison.csv", index=False)
    pd.DataFrame(detailed).to_csv(output / "classification_reports.csv", index=False)
    pd.DataFrame(excluded_diag).to_csv(output / "excluded_diagnostics.csv", index=False)
    count_removed = Counter(int(target) for target in excluded_targets)
    pd.DataFrame([
        {"code": int(code), "classe": names[code], "test_complet": full_counts[code],
         "exclues": count_removed[code], "conservees": full_counts[code] - count_removed[code]}
        for code in classes
    ]).to_csv(output / "overlap_by_class.csv", index=False)
    pd.DataFrame({"position_test_base_0": positions, "Label_encoded": excluded_targets}).to_csv(
        output / "excluded_positions.csv", index=False
    )
    return {
        "test_rows_full": total, "excluded_rows": len(positions), "retained_rows": len(y_clean),
        "cross_match": "Égalité octet par octet des 63 champs CSV, labels exclus",
        "verified_csv_sha256": {name: metadata["input_sha256"][name] for name in ("train.csv", "test.csv")},
        "full_metrics_and_per_class_reports_reproduced": True,
        "models": list(metadata["models"]),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Reproduire sous Windows l'évaluation sans chevauchement avec les modèles finaux."
    )
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="Nouveau dossier de sortie. Un dossier existant est refusé.")
    output = parser.parse_args().output_dir.resolve()
    if output.exists():
        parser.error(f"Le dossier existe déjà : {output}")
    metadata_path = MODELS / "metadata.json"
    required = [metadata_path, DATA / "train.csv", DATA / "test.csv",
                REPORTS / "results.csv", REPORTS / "classification_reports.csv"]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        parser.error("Fichiers requis manquants : " + ", ".join(missing))
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert metadata["mode"] == "final"
    assert metadata["csv_train_rows"] == 2_016_552 and metadata["csv_test_rows"] == 504_139

    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    try:
        summary = run(metadata, output)
    finally:
        stop.set()
        thread.join()
    summary["memory"] = {
        "seconds": round(perf_counter() - start, 2), "samples": len(samples), "sample_seconds": 2,
        "peak_rss": max(samples, key=lambda row: row["rss_mib"], default=None),
        "peak_private": max(samples, key=lambda row: row["private_mib"], default=None),
        "min_free_ram_mib": min((row["free_ram_mib"] for row in samples), default=None),
        "min_commit_headroom_mib": min((row["commit_headroom_mib"] for row in samples), default=None),
        "monitor_errors": monitor_errors,
    }
    (output / "validation.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Évaluation validée et écrite dans {output}")


if __name__ == "__main__":
    main()
