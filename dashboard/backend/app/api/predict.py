from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from typing import List, Dict, Any, Optional
import json
import asyncio
import time
from datetime import datetime
import uuid

from app.services.ids_service import ids_service
from app.schemas.predict import (
    PredictionRequest, PredictionResponse, PredictionResult,
    ModelInfoResponse, FeatureImportanceResponse,
    AttackSampleRequest, AttackSampleResponse,
    AlertEvent, WebSocketMessage, StatsResponse,
    SeverityLevel, TopPrediction
)

router = APIRouter()

# In-memory storage for demo (in production, use Redis/database)
connected_websockets: List[WebSocket] = []
alert_history: List[AlertEvent] = []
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


async def update_stats(results: List[PredictionResult]):
    """Update global statistics with new predictions."""
    stats["total_predictions"] += len(results)
    
    for r in results:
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
            alert = AlertEvent(
                id=str(uuid.uuid4())[:8],
                timestamp=datetime.utcnow().isoformat() + "Z",
                source_ip=f"192.168.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}",
                destination_ip=f"10.0.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}",
                attack_type=r.predicted_class_name,
                severity=SeverityLevel(r.severity),
                confidence=r.confidence,
                category=r.category,
                details={
                    "top_predictions": [p.model_dump() for p in r.top_predictions],
                    "is_rare": r.is_rare_class
                }
            )
            alert_history.append(alert)
            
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


@router.post("/model/switch")
async def switch_model(payload: Dict[str, str]):
    """Switch the active ML model (XGBoost, KNN, Logistic Regression, Random Forest)."""
    model_name = payload.get("model_name", "")
    try:
        active = ids_service.switch_model(model_name)
        return {"active_model": active, "available_models": list(ids_service.AVAILABLE_MODELS.keys())}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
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

        csv_model_map = {
            "XGBoost": "XGBoost",
            "KNN": "KNN",
            "Logistic Regression": "Régression logistique",
            "Random Forest": "Random Forest",
        }
        target_csv_model = csv_model_map.get(ids_service._active_model_name, "XGBoost")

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
        
        # Run prediction
        results = ids_service.predict_with_details(request.features, top_k=request.top_k)
        
        # Convert to response format
        prediction_results = [
            PredictionResult(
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
        await update_stats(prediction_results)
        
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