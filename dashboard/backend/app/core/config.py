from pathlib import Path
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    PROJECT_NAME: str = "Cybershield IDS"
    API_V1_STR: str = "/api/v1"
    
    # Backend paths
    PROJECT_ROOT: Path = Path(__file__).resolve().parents[4]
    MODELS_DIR: Path = PROJECT_ROOT / "models"
    DATA_DIR: Path = PROJECT_ROOT / "data"
    SRC_DIR: Path = PROJECT_ROOT / "src"
    
    # Model files
    XGBOOST_MODEL_PATH: Path = MODELS_DIR / "xgboost.json"
    SCALER_PATH: Path = DATA_DIR / "scaler.pkl"
    ENCODER_PATH: Path = DATA_DIR / "label_encoder.pkl"
    FEATURES_PATH: Path = DATA_DIR / "feature_columns.pkl"
    METADATA_PATH: Path = MODELS_DIR / "metadata.json"
    
    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    RELOAD: bool = True
    
    # WebSocket
    WS_HEARTBEAT_INTERVAL: int = 30
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
