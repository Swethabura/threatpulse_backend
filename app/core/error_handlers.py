import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import JSONResponse

from app.core.exceptions import AppError

logger = logging.getLogger(__name__)

async def app_error_handler(
    request: Request,
    exc: AppError
) -> JSONResponse:
    response = {
        "success": False,
        "message": exc.message,
        "error_code": exc.error_code
    }
    
    if exc.details is not None:
        response["details"] = exc.details
        
    return JSONResponse(
        status_code=exc.status_code,
        content=response
    )
    
async def validation_error_handler(
    request: Request,
    exc: RequestValidationError
) -> JSONResponse:
    errors = [
        {
            "field": ".".join(str(part) for part in error["loc"]),
            "message": error["msg"],
            "type": error["type"]
        }
        for error in exc.errors()
    ]
    
    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "message": "Request validation failed",
            "errorCode": "VALIDATION_ERROR",
            "details": errors
        },
    )
    
async def http_error_handler(
    request: Request,
    exc: StarletteHTTPException
)-> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "success": False,
            "message": str(exc.detail),
            "errorCode": "HTTP_ERROR",
        },
    )
    
async def unexpected_error_handler(
    request: Request,
    exc: Exception
) -> JSONResponse:
    logger.exception(
        "Unexpected error | method=%s | path=%s",
        request.method,
        request.url.path
    )
    
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "message": "An unexpected error occurred",
            "errorCode": "INTERNAL_SERVER_ERROR"
        },
    )
    
def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, app_error_handler)
    app.add_exception_handler(RequestValidationError,validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_error_handler)
    app.add_exception_handler(Exception, unexpected_error_handler)