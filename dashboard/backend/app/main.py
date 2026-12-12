"""
AI IDS Dashboard - FastAPI Backend
Real-time intrusion detection system with WebSocket alerts and 3D visualization support.
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import uvicorn

from app.core.config import settings
from app.api import predict
from app.services.ids_service import ids_service


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    # Startup
    print("Starting AI IDS Dashboard...")
    try:
        ids_service.load()
        print(f"Model loaded: {ids_service.is_loaded}")
        print(f"Features: {len(ids_service.feature_columns)}")
        print(f"Classes: {len(ids_service.class_names)}")
    except Exception as e:
        print(f"Warning: Could not load model: {e}")
    
    yield
    
    # Shutdown
    print("Shutting down AI IDS Dashboard...")


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Real-time Intrusion Detection System Dashboard with AI-powered threat detection",
    version="1.0.0",
    lifespan=lifespan
)

# CORS configuration for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "http://127.0.0.1:3000", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(predict.router, prefix=settings.API_V1_STR)


@app.get("/")
async def root():
    return {
        "name": settings.PROJECT_NAME,
        "version": "1.0.0",
        "status": "running",
        "model_loaded": ids_service.is_loaded,
        "docs": "/docs",
        "ws_endpoint": "/api/v1/ws"
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "model_loaded": ids_service.is_loaded,
        "features": len(ids_service.feature_columns) if ids_service.is_loaded else 0
    }


if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.RELOAD
    )