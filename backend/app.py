"""
FastAPI Backend for Phishing Detection
Provides REST API endpoints for real-time phishing detection
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, HttpUrl
from typing import List, Dict, Any, Optional
import joblib
import numpy as np
import pandas as pd
from loguru import logger
import time
from datetime import datetime
from cachetools import TTLCache
import uvicorn
import os
from feature_extractor import URLFeatureExtractor

# Initialize FastAPI app
app = FastAPI(
    title="Phishing Detection API",
    description="Advanced phishing detection system using machine learning",
    version="1.0.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify allowed origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize components
try:
    model = joblib.load('model.pkl')
    scaler = joblib.load('scaler.pkl')
    feature_extractor = URLFeatureExtractor()
    
    # Load feature names
    with open('feature_names.txt', 'r') as f:
        feature_names = f.read().split('\n')
    
    logger.info("Model and components loaded successfully")
except Exception as e:
    logger.error(f"Error loading model: {e}")
    model = None
    scaler = None
    feature_extractor = None

# Initialize cache for URL results (TTL: 1 hour)
url_cache = TTLCache(maxsize=1000, ttl=3600)

# Request/Response models
class URLCheckRequest(BaseModel):
    url: HttpUrl
    include_features: bool = False

class BatchURLCheckRequest(BaseModel):
    urls: List[HttpUrl]
    include_features: bool = False

class PredictionResponse(BaseModel):
    url: str
    prediction: str
    confidence: float
    risk_level: str
    processing_time: float
    timestamp: str
    features: Optional[Dict[str, Any]] = None

class BatchPredictionResponse(BaseModel):
    results: List[PredictionResponse]
    total_urls: int
    phishing_detected: int
    processing_time: float

class ModelInfoResponse(BaseModel):
    model_type: str
    features_count: int
    accuracy: Optional[float] = None
    version: str
    last_updated: str

class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    timestamp: str

# Utility functions
def get_risk_level(confidence: float, prediction: str) -> str:
    """Determine risk level based on prediction and confidence"""
    if prediction == "Phishing":
        if confidence >= 0.8:
            return "High Risk"
        elif confidence >= 0.6:
            return "Medium Risk"
        else:
            return "Low Risk"
    else:
        if confidence >= 0.9:
            return "Very Safe"
        elif confidence >= 0.7:
            return "Safe"
        else:
            return "Caution"

def format_features(features_array: List[float]) -> Dict[str, Any]:
    """Format features for response"""
    features_dict = {}
    for i, (name, value) in enumerate(zip(feature_names, features_array)):
        features_dict[name] = int(value) if isinstance(value, (np.integer, np.floating)) else value
    return features_dict

# API Endpoints
@app.get("/", response_model=Dict[str, str])
async def root():
    """Root endpoint"""
    return {
        "message": "Phishing Detection API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health"
    }

@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    return HealthResponse(
        status="healthy",
        model_loaded=model is not None,
        timestamp=datetime.now().isoformat()
    )

@app.get("/model/info", response_model=ModelInfoResponse)
async def get_model_info():
    """Get model information"""
    if not model:
        raise HTTPException(status_code=503, detail="Model not loaded")
    
    return ModelInfoResponse(
        model_type=type(model).__name__,
        features_count=len(feature_names),
        accuracy=None,  # Would load from training metrics
        version="1.0.0",
        last_updated=datetime.now().isoformat()
    )

@app.post("/predict", response_model=PredictionResponse)
async def predict_phishing(request: URLCheckRequest):
    """Predict if a URL is phishing"""
    if not model or not scaler or not feature_extractor:
        raise HTTPException(status_code=503, detail="Model not available")
    
    start_time = time.time()
    url_str = str(request.url)
    
    try:
        # Check cache first
        cache_key = f"{url_str}:{request.include_features}"
        if cache_key in url_cache:
            cached_result = url_cache[cache_key]
            cached_result["timestamp"] = datetime.now().isoformat()
            return PredictionResponse(**cached_result)
        
        # Extract features
        features = feature_extractor.extract_features(url_str)
        
        # Scale features
        features_scaled = scaler.transform([features])
        
        # Make prediction
        prediction_proba = model.predict_proba(features_scaled)[0]
        prediction_class = model.predict(features_scaled)[0]
        
        # Format results
        prediction = "Phishing" if prediction_class == 1 else "Legitimate"
        confidence = float(max(prediction_proba))
        risk_level = get_risk_level(confidence, prediction)
        processing_time = time.time() - start_time
        
        # Prepare response
        response_data = {
            "url": url_str,
            "prediction": prediction,
            "confidence": confidence,
            "risk_level": risk_level,
            "processing_time": processing_time,
            "timestamp": datetime.now().isoformat()
        }
        
        # Add features if requested
        if request.include_features:
            response_data["features"] = format_features(features)
        
        # Cache the result
        url_cache[cache_key] = response_data
        
        logger.info(f"Prediction for {url_str}: {prediction} (confidence: {confidence:.3f})")
        
        return PredictionResponse(**response_data)
        
    except Exception as e:
        logger.error(f"Error predicting URL {url_str}: {e}")
        raise HTTPException(status_code=500, detail=f"Prediction failed: {str(e)}")

@app.post("/predict/batch", response_model=BatchPredictionResponse)
async def predict_batch(request: BatchURLCheckRequest):
    """Predict multiple URLs at once"""
    if not model or not scaler or not feature_extractor:
        raise HTTPException(status_code=503, detail="Model not available")
    
    start_time = time.time()
    results = []
    phishing_count = 0
    
    try:
        for url in request.urls:
            url_str = str(url)
            
            # Check cache first
            cache_key = f"{url_str}:{request.include_features}"
            if cache_key in url_cache:
                cached_result = url_cache[cache_key]
                cached_result["timestamp"] = datetime.now().isoformat()
                result = PredictionResponse(**cached_result)
            else:
                # Extract features and predict
                features = feature_extractor.extract_features(url_str)
                features_scaled = scaler.transform([features])
                
                prediction_proba = model.predict_proba(features_scaled)[0]
                prediction_class = model.predict(features_scaled)[0]
                
                prediction = "Phishing" if prediction_class == 1 else "Legitimate"
                confidence = float(max(prediction_proba))
                risk_level = get_risk_level(confidence, prediction)
                
                response_data = {
                    "url": url_str,
                    "prediction": prediction,
                    "confidence": confidence,
                    "risk_level": risk_level,
                    "processing_time": 0.0,  # Will be calculated for batch
                    "timestamp": datetime.now().isoformat()
                }
                
                if request.include_features:
                    response_data["features"] = format_features(features)
                
                # Cache the result
                url_cache[cache_key] = response_data
                
                result = PredictionResponse(**response_data)
            
            results.append(result)
            if result.prediction == "Phishing":
                phishing_count += 1
        
        total_processing_time = time.time() - start_time
        
        # Update processing times for individual results
        for result in results:
            result.processing_time = total_processing_time / len(results)
        
        return BatchPredictionResponse(
            results=results,
            total_urls=len(results),
            phishing_detected=phishing_count,
            processing_time=total_processing_time
        )
        
    except Exception as e:
        logger.error(f"Error in batch prediction: {e}")
        raise HTTPException(status_code=500, detail=f"Batch prediction failed: {str(e)}")

@app.get("/features")
async def get_features_info():
    """Get information about features used by the model"""
    return {
        "features": feature_names,
        "total_features": len(feature_names),
        "feature_descriptions": {
            "having_IP_Address": "URL contains IP address",
            "URL_Length": "Length of URL (short/medium/long)",
            "Shortining_Service": "Uses URL shortening service",
            "having_At_Symbol": "URL contains @ symbol",
            "double_slash_redirecting": "Contains double slash redirect",
            "Prefix_Suffix": "Domain has prefix/suffix with -",
            "having_Sub_Domain": "Number of subdomains",
            "SSLfinal_State": "SSL certificate validity",
            "Domain_registeration_length": "Domain registration duration",
            "Favicon": "Favicon matches domain",
            "port": "Uses standard port",
            "HTTPS_token": "Domain contains https token",
            "Request_URL": "Request URL matches domain",
            "URL_of_Anchor": "Anchor URLs match domain",
            "Links_in_tags": "Links in meta/script tags",
            "SFH": "Server Form Handler",
            "Submitting_to_email": "Form submits to email",
            "Abnormal_URL": "URL seems abnormal",
            "Redirect": "Page uses redirects",
            "on_mouseover": "OnMouseOver event changes status bar",
            "RightClick": "Right click disabled",
            "popUpWidnow": "Uses pop-up windows",
            "Iframe": "Uses iframe",
            "age_of_domain": "Age of domain",
            "DNSRecord": "DNS record exists",
            "web_traffic": "Web traffic rank",
            "Page_Rank": "Google Page Rank",
            "Google_Index": "Indexed by Google",
            "Links_pointing_to_page": "Number of backlinks",
            "Statistical_report": "Hosted on known hosting"
        }
    }

@app.get("/stats")
async def get_stats():
    """Get API usage statistics"""
    return {
        "cache_size": len(url_cache),
        "cache_max_size": url_cache.maxsize,
        "model_loaded": model is not None,
        "uptime": "N/A",  # Would track actual uptime
        "total_requests": "N/A"  # Would track actual requests
    }

@app.delete("/cache")
async def clear_cache():
    """Clear the URL cache"""
    url_cache.clear()
    return {"message": "Cache cleared successfully"}

# Error handlers
@app.exception_handler(404)
async def not_found_handler(request, exc):
    return JSONResponse(
        status_code=404,
        content={"error": "Endpoint not found"}
    )

@app.exception_handler(500)
async def internal_error_handler(request, exc):
    logger.error(f"Internal server error: {exc}")
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"}
    )

# Background task for model monitoring
async def monitor_model_performance():
    """Background task to monitor model performance"""
    while True:
        # This would implement actual monitoring logic
        await asyncio.sleep(300)  # Check every 5 minutes

# Startup event
@app.on_event("startup")
async def startup_event():
    logger.info("Phishing Detection API starting up...")
    # Start background monitoring
    # asyncio.create_task(monitor_model_performance())

# Shutdown event
@app.on_event("shutdown")
async def shutdown_event():
    logger.info("Phishing Detection API shutting down...")

if __name__ == "__main__":
    # Configure logging
    logger.add("logs/api.log", rotation="1 day", retention="30 days")
    
    # Run the API
    uvicorn.run(
        "app:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
