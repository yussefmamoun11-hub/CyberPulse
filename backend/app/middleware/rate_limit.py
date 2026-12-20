"""Redis-backed, route-aware rate limiting for CyberPulse API."""
from __future__ import annotations

import hashlib
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Optional

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.core.config import settings
from app.core.security import decode_access_token

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RateLimitPolicy:
    name: str
    limit: int
    window_seconds: int
    identity_scope: str = "user"


# Redis Lua script makes the sliding-window decision atomic across API workers.
SLIDING_WINDOW_LUA = r"""
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
local count = redis.call('ZCARD', KEYS[1])
if count >= limit then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  local retry = 1
  if oldest[2] then
    retry = math.max(1, math.ceil(window - (now - tonumber(oldest[2]))))
  end
  redis.call('EXPIRE', KEYS[1], window)
  return {0, 0, retry, count}
end
redis.call('ZADD', KEYS[1], now, member)
redis.call('EXPIRE', KEYS[1], window)
return {1, limit - count - 1, 0, count + 1}
"""


redis_url = settings.RATE_LIMIT_REDIS_URL or settings.CELERY_BROKER_URL
redis_client = Redis.from_url(
    redis_url,
    decode_responses=True,
    socket_connect_timeout=0.5,
    socket_timeout=0.5,
    health_check_interval=30,
)


def policy_for_request(method: str, path: str) -> Optional[RateLimitPolicy]:
    method = method.upper()
    if path in {"/", "/health", "/docs", "/openapi.json", "/redoc"}:
        return None
    if method == "POST" and path == "/api/v1/auth/login":
        return RateLimitPolicy("auth-login", 10, 900, "ip")
    if method == "POST" and path == "/api/v1/auth/register":
        return RateLimitPolicy("auth-register", 5, 3600, "ip")
    if path.startswith("/api/v1/chat/"):
        return RateLimitPolicy("chat", 30, 60, "user")
    if path.startswith(("/api/v1/assets", "/api/v1/vulnerabilities", "/api/v1/dashboard")):
        return RateLimitPolicy("security-resource-read", 60, 60, "user")
    if path.startswith("/api/v1/"):
        return RateLimitPolicy("api-general", 120, 60, "user")
    return None


def _request_identity(request: Request, policy: RateLimitPolicy) -> str:
    if policy.identity_scope == "user":
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            token = authorization.split(" ", 1)[1].strip()
            try:
                payload = decode_access_token(token)
                subject = payload.get("sub")
                if subject is not None:
                    return f"user:{subject}"
            except Exception:
                pass
    client_host = request.client.host if request.client else "unknown"
    return f"ip:{client_host}"


def _redis_key(policy: RateLimitPolicy, identity: str) -> str:
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]
    return f"cyberpulse:ratelimit:{policy.name}:{digest}"


async def consume(redis: Redis, key: str, policy: RateLimitPolicy, *, now: Optional[float] = None, member: Optional[str] = None):
    timestamp = time.time() if now is None else float(now)
    nonce = member or uuid.uuid4().hex
    result = await redis.eval(
        SLIDING_WINDOW_LUA,
        1,
        key,
        timestamp,
        policy.window_seconds,
        policy.limit,
        nonce,
    )
    allowed, remaining, retry_after, count = (int(value) for value in result)
    return allowed == 1, remaining, retry_after, count


class RedisRateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if not settings.RATE_LIMIT_ENABLED:
            return await call_next(request)

        policy = policy_for_request(request.method, request.url.path)
        if policy is None:
            return await call_next(request)

        identity = _request_identity(request, policy)
        key = _redis_key(policy, identity)
        try:
            allowed, remaining, retry_after, count = await consume(redis_client, key, policy)
        except RedisError as exc:
            # Fail open to preserve API availability, but expose degraded limiter status.
            logger.error("CyberPulse Redis rate limiter unavailable: %s", type(exc).__name__)
            response = await call_next(request)
            response.headers["X-RateLimit-Status"] = "unavailable"
            response.headers["X-RateLimit-Policy"] = policy.name
            return response

        headers = {
            "X-RateLimit-Status": "active",
            "X-RateLimit-Policy": f"{policy.name};limit={policy.limit};window={policy.window_seconds}s",
            "X-RateLimit-Limit": str(policy.limit),
            "X-RateLimit-Remaining": str(max(0, remaining)),
        }
        if not allowed:
            headers["Retry-After"] = str(max(1, retry_after))
            headers["X-RateLimit-Remaining"] = "0"
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded. Retry after the indicated interval.",
                    "retry_after_seconds": max(1, retry_after),
                    "policy": policy.name,
                },
                headers=headers,
            )

        response = await call_next(request)
        for name, value in headers.items():
            response.headers[name] = value
        return response
