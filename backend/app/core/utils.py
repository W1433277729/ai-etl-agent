"""全仓库共享的轻量级基础工具函数。

统一收敛原先分散在 API 路由、Harness 服务与编排节点中的通用辅助函数，
提供下划线内部别名与无下划线公开别名。
"""

from __future__ import annotations

import base64
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from fastapi import HTTPException
from fastapi.responses import JSONResponse

__all__ = [
    "_as_uuid",
    "_attr",
    "_b64url_decode",
    "_b64url_encode",
    "_enum_value",
    "_error_response",
    "_http_error",
    "_structured_errors",
    "as_uuid",
    "attr",
    "b64url_decode",
    "b64url_encode",
    "enum_value",
    "error_response",
    "http_error",
    "structured_errors",
]


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    """安全读取 Mapping 键或对象属性。"""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> str:
    """提取枚举的 ``.value`` 或回退为字符串。"""
    return str(value.value) if hasattr(value, "value") else str(value)


def _as_uuid(value: Any) -> uuid.UUID:
    """将 ``UUID`` 或字符串安全转换为 ``uuid.UUID``。"""
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _http_error(status_code: int, code: str) -> HTTPException:
    """构造以错误码作为 ``detail`` 的 ``HTTPException``。"""
    return HTTPException(status_code=status_code, detail=code)


def _error_response(
    status_code: int,
    code: str,
    message: str | None = None,
    *,
    details: Any = None,
) -> JSONResponse:
    """构造统一结构化 JSON 错误响应。"""
    body: dict[str, Any] = {
        "error_code": code,
        "message": message if message is not None else code,
    }
    if details is not None:
        body["details"] = details
    return JSONResponse(status_code=status_code, content=body)


def _structured_errors(
    errors: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """将结构化错误序列规范化为纯 ``dict`` 列表。"""
    if not errors:
        return []
    return [dict(item) for item in errors if isinstance(item, Mapping)]


def _b64url_encode(raw: bytes) -> str:
    """无填充 Base64URL 编码。"""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    """无填充 Base64URL 解码。"""
    if not isinstance(encoded, str):
        raise TypeError("Base64URL 输入必须是字符串")
    padded = encoded + "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


attr = _attr
enum_value = _enum_value
as_uuid = _as_uuid
http_error = _http_error
error_response = _error_response
structured_errors = _structured_errors
b64url_encode = _b64url_encode
b64url_decode = _b64url_decode
