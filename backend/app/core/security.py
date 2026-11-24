"""安全内核：密码哈希、JWT 认证、五角色 RBAC 与职责分离（SoD）守卫。

- 密码使用真实的 ``hashlib.scrypt``（随机 salt）哈希，禁止明文存储。
- JWT 使用 PyJWT 真实签名/验签，载荷包含 sub / tenant_id / username / roles。
- ``require_roles`` 是 FastAPI 角色守卫工厂。
- ``enforce_separation_of_duties`` 是纯函数，按任务卡顺序校验：
  1. 禁止自批；
  2. 禁止同一人兼任多个审批槽位；
  3. 禁止缺少槽位所需审批角色。

演示账号仅用于本地演示；``APP_ENV=production`` 时认证端点会拒绝 demo 登录。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings
from app.models.enums import RoleEnum
from app.models.harness import ApprovalSlot

__all__ = [
    "DEMO_PERSONA_PASSWORD",
    "DemoPersona",
    "UserContext",
    "authenticate_persona",
    "create_access_token",
    "decode_access_token",
    "enforce_separation_of_duties",
    "get_current_user",
    "get_current_user_context",
    "get_demo_persona",
    "get_demo_personas",
    "hash_password",
    "require_roles",
    "verify_password",
]


# ---------------------------------------------------------------------------
# 用户上下文
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class UserContext:
    """认证后的请求上下文。"""

    user_id: UUID
    tenant_id: UUID
    username: str
    roles: set[RoleEnum]
    project_id: UUID | None = None


# ---------------------------------------------------------------------------
# 密码哈希（scrypt + 随机 salt）
# ---------------------------------------------------------------------------
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_SALT_BYTES = 16
_SCRYPT_SCHEME = "scrypt"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))


def hash_password(password: str) -> str:
    """使用 scrypt 对密码做不可逆哈希，返回 ``scrypt$n$r$p$salt$hash``。"""
    if not isinstance(password, str) or not password:
        raise ValueError("密码必须是非空字符串")
    salt = os.urandom(_SCRYPT_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return (
        f"{_SCRYPT_SCHEME}${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}"
        f"${_b64url_encode(salt)}${_b64url_encode(derived)}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """常量时间校验密码；格式错误一律返回 False。"""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    try:
        scheme, n_raw, r_raw, p_raw, salt_raw, hash_raw = stored_hash.split("$")
        if scheme != _SCRYPT_SCHEME:
            return False
        salt = _b64url_decode(salt_raw)
        expected = _b64url_decode(hash_raw)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_raw),
            r=int(r_raw),
            p=int(p_raw),
            dklen=len(expected),
        )
    except (ValueError, TypeError, MemoryError):
        return False
    return hmac.compare_digest(derived, expected)


# ---------------------------------------------------------------------------
# JWT 签发与验签
# ---------------------------------------------------------------------------
def create_access_token(
    user: UserContext,
    expires_delta: timedelta | None = None,
    settings: Settings | None = None,
) -> str:
    """签发访问令牌；默认 TTL 取 ``Settings.jwt_expire_minutes``。"""
    resolved = settings or get_settings()
    issued_at = datetime.now(UTC)
    expires_at = issued_at + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=resolved.jwt_expire_minutes)
    )
    payload = {
        "sub": str(user.user_id),
        "tenant_id": str(user.tenant_id),
        "username": user.username,
        "roles": sorted(role.value for role in user.roles),
        "typ": "access",
        "iss": "etl-agent-control-plane",
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    if user.project_id is not None:
        payload["project_id"] = str(user.project_id)
    return jwt.encode(payload, resolved.jwt_secret_key, algorithm=resolved.jwt_algorithm)


def decode_access_token(token: str, settings: Settings | None = None) -> UserContext:
    """验签并解析访问令牌；失败统一抛出 401。"""
    resolved = settings or get_settings()
    try:
        payload = jwt.decode(
            token,
            resolved.jwt_secret_key,
            algorithms=[resolved.jwt_algorithm],
            options={
                "require": [
                    "sub",
                    "tenant_id",
                    "username",
                    "roles",
                    "typ",
                    "iat",
                    "exp",
                ]
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_TOKEN_EXPIRED",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_INVALID_TOKEN",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if payload.get("typ") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_INVALID_TOKEN_TYPE",
        )

    try:
        user_id = UUID(str(payload["sub"]))
        tenant_id = UUID(str(payload["tenant_id"]))
        roles = {RoleEnum(role) for role in payload["roles"]}
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_INVALID_TOKEN_CLAIMS",
        ) from exc

    username = str(payload["username"])
    if not username or not roles:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_INVALID_TOKEN_CLAIMS",
        )

    project_id: UUID | None = None
    raw_project_id = payload.get("project_id")
    if raw_project_id:
        try:
            project_id = UUID(str(raw_project_id))
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="AUTH_INVALID_TOKEN_CLAIMS",
            ) from exc

    return UserContext(
        user_id=user_id,
        tenant_id=tenant_id,
        username=username,
        roles=roles,
        project_id=project_id,
    )


def get_current_user_context(
    token: str,
    settings: Settings | None = None,
) -> UserContext:
    """任务卡要求的纯函数入口：从 token 解析 UserContext。"""
    return decode_access_token(token, settings=settings)


# ---------------------------------------------------------------------------
# FastAPI 依赖：Bearer 提取、角色守卫
# ---------------------------------------------------------------------------
bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> UserContext:
    """从 ``Authorization: Bearer <token>`` 解析当前用户。"""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_MISSING_BEARER_TOKEN",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return get_current_user_context(credentials.credentials, settings=settings)


def require_roles(*allowed_roles: RoleEnum) -> Callable[..., Awaitable[UserContext]]:
    """角色守卫工厂：使用项目级角色上下文校验当前用户至少持有其中一个角色。"""
    if not allowed_roles:
        raise ValueError("require_roles 至少需要一个角色")
    allowed = frozenset(allowed_roles)

    from app.core.projects import get_project_user_context

    async def _guard(user: UserContext = Depends(get_project_user_context)) -> UserContext:
        if not user.roles.intersection(allowed):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="RBAC_INSUFFICIENT_ROLE",
            )
        return user

    return _guard


# ---------------------------------------------------------------------------
# 职责分离（SoD）纯函数
# ---------------------------------------------------------------------------
def enforce_separation_of_duties(
    maker_id: UUID,
    existing_approvals: list[ApprovalSlot],
    current_actor_id: UUID,
    required_slot_role: RoleEnum,
    actor_roles: set[RoleEnum],
) -> None:
    """按任务卡顺序校验四眼原则；通过则正常返回，违反则抛 403。"""
    # 1. 禁止自批
    if current_actor_id == maker_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN",
        )

    # 2. 禁止同一人兼任多个审批槽位
    if any(
        slot.approver_id is not None and slot.approver_id == current_actor_id
        for slot in existing_approvals
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN",
        )

    # 3. 禁止缺少槽位所需审批角色
    if required_slot_role not in actor_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC_INSUFFICIENT_APPROVAL_ROLE",
        )


# ---------------------------------------------------------------------------
# 演示账号（5 个独立角色；仅供本地演示，生产环境禁用）
# ---------------------------------------------------------------------------
DEMO_PERSONA_PASSWORD = "Demo#2026"  # noqa: S105 - 仅用于本地演示，生产环境禁用 demo 登录

_DEMO_TENANT_ID = UUID("00000000-0000-0000-0000-000000000001")

_DEMO_PERSONA_SPECS: tuple[tuple[str, str, UUID, RoleEnum], ...] = (
    (
        "maker_alice",
        "Alice (Maker)",
        UUID("11111111-1111-4111-8111-111111111111"),
        RoleEnum.MAKER,
    ),
    (
        "checker_data_bob",
        "Bob (Data Approver)",
        UUID("22222222-2222-4222-8222-222222222222"),
        RoleEnum.DATA_APPROVER,
    ),
    (
        "checker_sec_charlie",
        "Charlie (Security Approver)",
        UUID("33333333-3333-4333-8333-333333333333"),
        RoleEnum.SECURITY_APPROVER,
    ),
    (
        "operator_dave",
        "Dave (Operator)",
        UUID("44444444-4444-4444-8444-444444444444"),
        RoleEnum.OPERATOR,
    ),
    (
        "auditor_eve",
        "Eve (Auditor)",
        UUID("55555555-5555-4555-8555-555555555555"),
        RoleEnum.AUDITOR,
    ),
)


@dataclass(frozen=True, slots=True)
class DemoPersona:
    """演示账号：用户上下文 + 展示名 + 密码哈希（绝不返回明文密码）。"""

    user: UserContext
    display_name: str
    password_hash: str


def _build_demo_personas() -> tuple[DemoPersona, ...]:
    personas: list[DemoPersona] = []
    for username, display_name, user_id, role in _DEMO_PERSONA_SPECS:
        personas.append(
            DemoPersona(
                user=UserContext(
                    user_id=user_id,
                    tenant_id=_DEMO_TENANT_ID,
                    username=username,
                    roles={role},
                ),
                display_name=display_name,
                password_hash=hash_password(DEMO_PERSONA_PASSWORD),
            )
        )
    return tuple(personas)


_DEMO_PERSONAS = _build_demo_personas()
_DEMO_PERSONA_BY_USERNAME = {persona.user.username: persona for persona in _DEMO_PERSONAS}
# 未知用户也执行一次哈希校验，降低用户名枚举的时序差异
_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing-only")


def get_demo_personas() -> tuple[DemoPersona, ...]:
    return _DEMO_PERSONAS


def get_demo_persona(username: str) -> DemoPersona | None:
    return _DEMO_PERSONA_BY_USERNAME.get(username)


def authenticate_persona(username: str, password: str) -> UserContext | None:
    """校验演示账号密码；成功返回 UserContext，失败返回 None。"""
    persona = _DEMO_PERSONA_BY_USERNAME.get(username)
    if persona is None:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        return None
    if not verify_password(password, persona.password_hash):
        return None
    return persona.user
