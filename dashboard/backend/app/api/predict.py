from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from typing import List, Dict, Any, Optional
import json
import asyncio
import sqlite3
import time
from datetime import datetime
from pathlib import Path
import uuid

from app.services.ids_service import ids_service
from app.schemas.predict import (
    PredictionRequest, PredictionResponse, PredictionResult,
    ModelInfoResponse, FeatureImportanceResponse,
    AttackSampleRequest, AttackSampleResponse,
    AlertEvent, WebSocketMessage, StatsResponse,
    SeverityLevel, TopPrediction, ClassMetrics, EvaluationMetricsResponse,
    TestSimulationRequest, TestSimulationPrediction, TestSimulationResponse,
    FlowMetadata
)

router = APIRouter()

# In-memory storage backed by SQLite so alerts survive restarts
connected_websockets: List[WebSocket] = []
alert_history: List[AlertEvent] = []
_ALERTS_DB_PATH = Path(__file__).resolve().parents[4] / "instance" / "live_alerts.sqlite3"


def _init_alerts_db() -> None:
    _ALERTS_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(_ALERTS_DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                destination_ip TEXT NOT NULL,
                protocol TEXT,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                category TEXT NOT NULL,
                details TEXT NOT NULL
            )
            """
        )


def _save_alert_to_db(alert: AlertEvent) -> None:
    with sqlite3.connect(_ALERTS_DB_PATH) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO alerts
            (id, timestamp, source_ip, destination_ip, protocol, attack_type, severity, confidence, category, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.id,
                alert.timestamp,
                alert.source_ip,
                alert.destination_ip,
                alert.protocol,
                alert.attack_type,
                alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity),
                alert.confidence,
                alert.category,
                json.dumps(alert.details),
            ),
        )


def _load_alerts_from_db() -> None:
    _init_alerts_db()
    with sqlite3.connect(_ALERTS_DB_PATH) as conn:
        rows = conn.execute(
            "SELECT id, timestamp, source_ip, destination_ip, protocol, attack_type, severity, confidence, category, details FROM alerts ORDER BY rowid ASC"
        ).fetchall()
    for row in rows:
        alert = AlertEvent(
            id=row[0],
            timestamp=row[1],
            source_ip=row[2],
            destination_ip=row[3],
            protocol=row[4],
            attack_type=row[5],
            severity=SeverityLevel(row[6]),
            confidence=row[7],
            category=row[8],
            details=json.loads(row[9]) if row[9] else {},
        )
        alert_history.append(alert)
        stats["total_predictions"] += 1
        stats["attack_predictions"] += 1
        stats["attacks_by_type"][alert.attack_type] = stats["attacks_by_type"].get(alert.attack_type, 0) + 1
        sev = alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity)
        stats["attacks_by_severity"][sev] = stats["attacks_by_severity"].get(sev, 0) + 1
        stats["attacks_by_category"][alert.category] = stats["attacks_by_category"].get(alert.category, 0) + 1
        stats["confidences"].append(alert.confidence)

# Sliding-window burst detector for live traffic (e.g. hping3 DDoS / hydra SSH-Patator)
# where each packet/attempt arrives as a separate short flow.
_burst_history: Dict[tuple, List[float]] = {}
DDOS_WINDOW_SECONDS = 5.0
DDOS_FLOW_THRESHOLD = 8
SSH_WINDOW_SECONDS = 15.0
SSH_FLOW_THRESHOLD = 5


def _detect_live_burst(
    source_ip: Optional[str],
    destination_ip: Optional[str],
    dest_port: int,
    now: float,
) -> Optional[tuple]:
    """Return (class_id, class_name, severity, category) if a live burst is detected."""
    if not source_ip or not destination_ip:
        return None

    if dest_port == 22:
        key = ("ssh", source_ip, destination_ip, 22)
        window = SSH_WINDOW_SECONDS
        threshold = SSH_FLOW_THRESHOLD
        match = (11, "SSH-Patator", "medium", "Brute Force")
    else:
        key = ("ddos", source_ip, destination_ip)
        window = DDOS_WINDOW_SECONDS
        threshold = DDOS_FLOW_THRESHOLD
        match = (2, "DDoS", "critical", "DoS")

    timestamps = [t for t in _burst_history.get(key, []) if now - t <= window]
    timestamps.append(now)
    _burst_history[key] = timestamps

    if len(timestamps) >= threshold:
        return match
    return None
stats = {
    "total_predictions": 0,
    "attack_predictions": 0,
    "benign_predictions": 0,
    "attacks_by_type": {},
    "attacks_by_severity": {},
    "attacks_by_category": {},
    "confidences": [],
    "start_time": time.time()
}
_load_alerts_from_db()


async def broadcast_to_websockets(message: WebSocketMessage):
    """Broadcast message to all connected websockets."""
    disconnected = []
    for ws in connected_websockets:
        try:
            await ws.send_text(message.model_dump_json())
        except Exception:
            disconnected.append(ws)
    
    # Remove disconnected
    for ws in disconnected:
        if ws in connected_websockets:
            connected_websockets.remove(ws)


async def update_stats(
    results: List[PredictionResult], flow_metadata: Optional[List[FlowMetadata]] = None
):
    """Update global statistics with new predictions."""
    stats["total_predictions"] += len(results)
    
    for result_index, r in enumerate(results):
        if r.is_attack:
            stats["attack_predictions"] += 1
            stats["attacks_by_type"][r.predicted_class_name] = stats["attacks_by_type"].get(r.predicted_class_name, 0) + 1
            stats["attacks_by_severity"][r.severity] = stats["attacks_by_severity"].get(r.severity, 0) + 1
            stats["attacks_by_category"][r.category] = stats["attacks_by_category"].get(r.category, 0) + 1
        else:
            stats["benign_predictions"] += 1
        
        stats["confidences"].append(r.confidence)
        
        # Create alert event for attacks
        if r.is_attack:
            metadata = (
                flow_metadata[result_index]
                if flow_metadata and result_index < len(flow_metadata)
                else None
            )
            alert = AlertEvent(
                id=r.prediction_id,
                timestamp=datetime.utcnow().isoformat() + "Z",
                source_ip=(metadata.source_ip if metadata and metadata.source_ip else "Not provided"),
                destination_ip=(metadata.destination_ip if metadata and metadata.destination_ip else "Not provided"),
                protocol=(metadata.protocol if metadata and metadata.protocol else None),
                attack_type=r.predicted_class_name,
                severity=SeverityLevel(r.severity),
                confidence=r.confidence,
                category=r.category,
                details={
                    "top_predictions": [p.model_dump() for p in r.top_predictions],
                    "is_rare": r.is_rare_class,
                    "sample_index": r.sample_index,
                }
            )
            alert_history.append(alert)
            _save_alert_to_db(alert)
            
            # Broadcast alert
            await broadcast_to_websockets(WebSocketMessage(
                type="alert",
                payload=alert.model_dump()
            ))
    
    # Broadcast updated stats
    await broadcast_to_websockets(WebSocketMessage(
        type="stats",
        payload=get_stats()
    ))


def get_stats() -> Dict[str, Any]:
    """Get current statistics."""
    avg_conf = sum(stats["confidences"]) / len(stats["confidences"]) if stats["confidences"] else 0
    return {
        "total_predictions": stats["total_predictions"],
        "attack_predictions": stats["attack_predictions"],
        "benign_predictions": stats["benign_predictions"],
        "attacks_by_type": stats["attacks_by_type"],
        "attacks_by_severity": stats["attacks_by_severity"],
        "attacks_by_category": stats["attacks_by_category"],
        "avg_confidence": round(avg_conf, 4),
        "uptime_seconds": round(time.time() - stats["start_time"], 1)
    }


@router.get("/model/info", response_model=ModelInfoResponse)
async def get_model_info():
    """Get model information."""
    try:
        info = ids_service.get_model_info()
        return info
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/model/features", response_model=List[str])
async def get_feature_columns():
    """Get list of required feature columns."""
    return ids_service.feature_columns


@router.get("/model/importance", response_model=List[FeatureImportanceResponse])
async def get_feature_importance(top_n: int = 15):
    """Get feature importance."""
    try:
        importance = ids_service.get_feature_importance(top_n=top_n)
        return [
            {"feature": feat, "importance": round(float(imp), 6)}
            for feat, imp in importance.items()
        ]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/model/evaluation")
async def get_model_evaluation():
    """Get model evaluation metrics from reports/machine_learning."""
    try:
        import csv
        from pathlib import Path

        repo_root = Path(__file__).resolve().parents[4]
        results_csv = repo_root / "reports" / "machine_learning" / "results.csv"
        cls_csv = repo_root / "reports" / "machine_learning" / "classification_reports.csv"

        overall = {
            "overall_accuracy": 0.9984,
            "macro_precision": 0.7914,
            "macro_recall": 0.8297,
            "macro_f1": 0.8050,
            "weighted_precision": 0.9986,
            "weighted_recall": 0.9984,
            "weighted_f1": 0.9985,
        }

        target_csv_model = "XGBoost"

        if results_csv.exists():
            with results_csv.open("r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    if row.get("model") == target_csv_model:
                        overall = {
                            "overall_accuracy": float(row["accuracy"]),
                            "macro_precision": float(row["precision_macro"]),
                            "macro_recall": float(row["recall_macro"]),
                            "macro_f1": float(row["f1_macro"]),
                            "weighted_precision": float(row["precision_weighted"]),
                            "weighted_recall": float(row["recall_weighted"]),
                            "weighted_f1": float(row["f1_weighted"]),
                        }
                        break

        per_class_metrics = []
        if cls_csv.exists():
            with cls_csv.open("r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    if row.get("model") == target_csv_model:
                        per_class_metrics.append(
                            ClassMetrics(
                                class_name=row["classe"],
                                precision=float(row["precision"]),
                                recall=float(row["recall"]),
                                f1_score=float(row["f1-score"]),
                                support=int(float(row["support"])),
                            )
                        )

        class_names = [m.class_name for m in per_class_metrics] or list(ids_service.CLASSES.values())
        return EvaluationMetricsResponse(
            **overall,
            per_class_metrics=per_class_metrics,
            confusion_matrix=[],
            class_names=class_names,
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/predict", response_model=PredictionResponse)
async def predict(request: PredictionRequest):
    """Run prediction on provided features."""
    try:
        # Validate input
        if not request.features:
            raise HTTPException(status_code=400, detail="No features provided")
        
        if len(request.features[0]) != len(ids_service.feature_columns):
            raise HTTPException(
                status_code=400,
                detail=f"Expected {len(ids_service.feature_columns)} features, got {len(request.features[0])}"
            )
        if request.flow_metadata and len(request.flow_metadata) != len(request.features):
            raise HTTPException(
                status_code=400,
                detail="flow_metadata must contain one entry per feature vector",
            )
        
        # Run prediction
        results = ids_service.predict_with_details(
            request.features,
            top_k=request.top_k,
            already_scaled=request.already_scaled,
        )

        # Apply live burst detection when flow_metadata is present
        if request.flow_metadata:
            now = time.time()
            for idx, r in enumerate(results):
                if not r["is_attack"]:
                    meta = request.flow_metadata[idx]
                    dest_port = int(round(request.features[idx][0]))
                    burst = _detect_live_burst(
                        meta.source_ip, meta.destination_ip, dest_port, now
                    )
                    if burst is not None:
                        cls_id, cls_name, severity, category = burst
                        r["predicted_class_id"] = cls_id
                        r["predicted_class_name"] = cls_name
                        r["is_attack"] = True
                        r["severity"] = severity
                        r["category"] = category
                        r["confidence"] = 0.95
                        r["top_predictions"] = [
                            {"class_id": cls_id, "class_name": cls_name, "probability": 0.95}
                        ] + [p for p in r["top_predictions"] if p["class_name"] != cls_name][: max(0, request.top_k - 1)]
        
        # Convert to response format
        prediction_results = [
            PredictionResult(
                prediction_id=uuid.uuid4().hex,
                sample_index=r["sample_index"],
                predicted_class_id=r["predicted_class_id"],
                predicted_class_name=r["predicted_class_name"],
                confidence=r["confidence"],
                top_predictions=[TopPrediction(**p) for p in r["top_predictions"]],
                is_attack=r["is_attack"],
                is_rare_class=r["is_rare_class"],
                severity=r["severity"],
                category=r["category"]
            )
            for r in results
        ]
        
        # Update stats and broadcast
        await update_stats(prediction_results, request.flow_metadata)
        
        return PredictionResponse(
            predictions=prediction_results,
            total_samples=len(results),
            attack_count=sum(1 for r in results if r["is_attack"]),
            benign_count=sum(1 for r in results if not r["is_attack"])
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/predict/single", response_model=PredictionResult)
async def predict_single(features: List[float], top_k: int = 3):
    """Run prediction on a single sample."""
    try:
        if len(features) != len(ids_service.feature_columns):
            raise HTTPException(
                status_code=400,
                detail=f"Expected {len(ids_service.feature_columns)} features, got {len(features)}"
            )
        
        results = ids_service.predict_with_details([features], top_k=top_k)
        r = results[0]
        
        result = PredictionResult(
            prediction_id=uuid.uuid4().hex,
            sample_index=0,
            predicted_class_id=r["predicted_class_id"],
            predicted_class_name=r["predicted_class_name"],
            confidence=r["confidence"],
            top_predictions=[TopPrediction(**p) for p in r["top_predictions"]],
            is_attack=r["is_attack"],
            is_rare_class=r["is_rare_class"],
            severity=r["severity"],
            category=r["category"]
        )
        
        await update_stats([result])
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/attack-simulator/generate", response_model=AttackSampleResponse)
async def generate_attack_samples(request: AttackSampleRequest):
    """Generate synthetic attack samples for demonstration."""
    try:
        df = ids_service.generate_synthetic_samples(
            n_samples=request.n_samples,
            attack_types=request.attack_types
        )
        
        # Determine which attack types were actually used
        if request.attack_types:
            used_types = request.attack_types
        else:
            used_types = list(ids_service.CLASSES.values())[1:]  # All except BENIGN
        
        return AttackSampleResponse(
            samples=df.values.tolist(),
            feature_columns=ids_service.feature_columns,
            attack_types_used=used_types
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/attack-simulator/types")
async def get_attack_types():
    """Get available attack types for simulation."""
    return {
        "attack_types": list(ids_service.CLASSES.values())[1:],  # Exclude BENIGN
        "rare_classes": ids_service.RARE_CLASSES,
        "severity": ids_service.SEVERITY,
        "categories": ids_service.CATEGORIES
    }


@router.get("/simulation/types")
async def get_test_simulation_types():
    """List attack labels available in the labeled held-out test set."""
    try:
        return await asyncio.to_thread(ids_service.get_test_attack_types)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/simulation/run", response_model=TestSimulationResponse)
async def run_test_simulation(request: TestSimulationRequest):
    """Classify real labeled test-set flows with XGBoost for a dashboard demo."""
    try:
        samples, expected_labels, _ = await asyncio.to_thread(
            ids_service.sample_test_flows,
            request.n_samples,
            request.attack_types,
        )
        raw_results = await asyncio.to_thread(
            ids_service.predict_with_details,
            samples,
            3,
            True,
        )

        simulation_results = [
            TestSimulationPrediction(
                prediction_id=uuid.uuid4().hex,
                sample_index=result["sample_index"],
                predicted_class_id=result["predicted_class_id"],
                predicted_class_name=result["predicted_class_name"],
                confidence=result["confidence"],
                top_predictions=[TopPrediction(**item) for item in result["top_predictions"]],
                is_attack=result["is_attack"],
                is_rare_class=result["is_rare_class"],
                severity=result["severity"],
                category=result["category"],
                expected_class_name=expected_labels[index],
                type_correct=result["predicted_class_name"] == expected_labels[index],
            )
            for index, result in enumerate(raw_results)
        ]
        await update_stats(simulation_results)

        detected = sum(item.is_attack for item in simulation_results)
        correctly_identified = sum(item.type_correct for item in simulation_results)
        total = len(simulation_results)
        return TestSimulationResponse(
            source="data/test.csv",
            samples_tested=total,
            detected_attacks=detected,
            correctly_identified=correctly_identified,
            attack_detection_rate=detected / total if total else 0.0,
            attack_type_accuracy=correctly_identified / total if total else 0.0,
            predictions=simulation_results,
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/stats", response_model=StatsResponse)
async def get_statistics():
    """Get current detection statistics."""
    return StatsResponse(**get_stats())


@router.get("/alerts", response_model=List[AlertEvent])
async def get_alerts(limit: int = 100):
    """Get recent alerts."""
    return alert_history[-limit:]


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time alerts and stats."""
    await websocket.accept()
    connected_websockets.append(websocket)
    
    try:
        # Send initial stats
        await websocket.send_text(WebSocketMessage(
            type="stats",
            payload=get_stats()
        ).model_dump_json())
        
        # Send recent alerts
        await websocket.send_text(WebSocketMessage(
            type="alerts_history",
            payload={"alerts": [a.model_dump() for a in alert_history[-50:]]}
        ).model_dump_json())
        
        # Keep connection alive
        while True:
            data = await websocket.receive_text()
            try:
                msg = json.loads(data)
                if msg.get("type") == "ping":
                    await websocket.send_text(json.dumps({"type": "pong", "timestamp": datetime.utcnow().isoformat()}))
                elif msg.get("type") == "subscribe":
                    # Handle subscription to specific event types
                    pass
            except json.JSONDecodeError:
                pass
                
    except WebSocketDisconnect:
        pass
    except Exception as e:
        print(f"WebSocket error: {e}")
    finally:
        if websocket in connected_websockets:
            connected_websockets.remove(websocket)


# Import numpy here to avoid circular import
import numpy as np
