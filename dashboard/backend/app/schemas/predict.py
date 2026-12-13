from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from enum import Enum


class SeverityLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FlowMetadata(BaseModel):
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = None


class PredictionRequest(BaseModel):
    features: List[List[float]] = Field(..., description="List of feature vectors (63 features each)")
    top_k: int = Field(default=3, ge=1, le=15, description="Number of top predictions to return")
    flow_metadata: Optional[List[FlowMetadata]] = None
    already_scaled: bool = Field(
        default=False,
        description="Set true only for flows already transformed with this project's scaler",
    )


class TopPrediction(BaseModel):
    class_id: int
    class_name: str
    probability: float


class PredictionResult(BaseModel):
    prediction_id: str
    sample_index: int
    predicted_class_id: int
    predicted_class_name: str
    confidence: float
    top_predictions: List[TopPrediction]
    is_attack: bool
    is_rare_class: bool
    severity: str
    category: str


class PredictionResponse(BaseModel):
    predictions: List[PredictionResult]
    total_samples: int
    attack_count: int
    benign_count: int


class TestSimulationRequest(BaseModel):
    n_samples: int = Field(default=15, ge=1, le=100)
    attack_types: List[str] = Field(default_factory=list)


class TestSimulationPrediction(PredictionResult):
    expected_class_name: str
    type_correct: bool


class TestSimulationResponse(BaseModel):
    source: str
    samples_tested: int
    detected_attacks: int
    correctly_identified: int
    attack_detection_rate: float
    attack_type_accuracy: float
    predictions: List[TestSimulationPrediction]


class ModelInfoResponse(BaseModel):
    model_type: str
    n_features: int
    n_classes: int
    feature_columns: List[str]
    classes: Dict[int, str]
    rare_classes: List[str]
    severity: Dict[str, str]
    categories: Dict[str, str]


class FeatureImportanceResponse(BaseModel):
    feature: str
    importance: float


class AttackSampleRequest(BaseModel):
    n_samples: int = Field(default=10, ge=1, le=100)
    attack_types: Optional[List[str]] = None


class AttackSampleResponse(BaseModel):
    samples: List[List[float]]
    feature_columns: List[str]
    attack_types_used: List[str]


class AlertEvent(BaseModel):
    id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: Optional[str] = None
    attack_type: str
    severity: SeverityLevel
    confidence: float
    category: str
    details: Dict[str, Any]


class WebSocketMessage(BaseModel):
    type: str  # "alert", "stats", "heartbeat", "prediction"
    payload: Dict[str, Any]


class StatsResponse(BaseModel):
    total_predictions: int
    attack_predictions: int
    benign_predictions: int
    attacks_by_type: Dict[str, int]
    attacks_by_severity: Dict[str, int]
    attacks_by_category: Dict[str, int]
    avg_confidence: float
    uptime_seconds: float


class ClassMetrics(BaseModel):
    class_name: str
    precision: float
    recall: float
    f1_score: float
    support: int


class EvaluationMetricsResponse(BaseModel):
    overall_accuracy: float
    macro_precision: float
    macro_recall: float
    macro_f1: float
    weighted_precision: float
    weighted_recall: float
    weighted_f1: float
    per_class_metrics: List[ClassMetrics]
    confusion_matrix: List[List[int]]
    class_names: List[str]
