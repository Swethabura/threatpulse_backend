from typing import Any


def success_response(
    message: str,
    data: Any = None,
    meta: dict[str, Any] | None = None
) -> dict[str, Any]:
    response = {
        "success": True,
        "message": message,
        "data": data,
    }
    
    if meta is not None:
        response["meta"] = meta
        
    return response