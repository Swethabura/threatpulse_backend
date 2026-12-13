import logging

from fastapi import FastAPI

from app.api.routes import intelligence
from app.core.config import settings
from app.core.error_handlers import register_error_handlers
from app.core.logging import setup_logging
from app.core.responses import success_response

setup_logging()

logger = logging.getLogger(__name__)

app = FastAPI(
    title=settings.app_name,
    description="Cyber Threat Intelligence Engine",
    version="0.1.0",
    debug=settings.debug
)

register_error_handlers(app)

@app.get("/")
async def root():
    logger.info("Root endpoint accessed")
    
    return success_response(
        message="ThreatPulse API is running",
        data={
            "app_name": settings.app_name,
            "environment": settings.app_env,
        },
    )
    
@app.get("/health")
async def health():
    return success_response(
        message="Application is healthy",
    )
    
@app.get("/test-error")
async def test_error():
    from app.core.exceptions import AppError

    raise AppError(
        message="Test vulnerability not found",
        error_code="VULNERABILITY_NOT_FOUND",
        status_code=404,
    )
    
app.include_router(
    intelligence.router,
    prefix="/api/intelligence",
    tags=["Intelligence"]
)