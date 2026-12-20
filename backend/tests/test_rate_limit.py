import asyncio

from app.middleware.rate_limit import (
    RateLimitPolicy,
    _redis_key,
    consume,
    policy_for_request,
)


class FakeRedis:
    def __init__(self):
        self.windows = {}

    async def eval(self, script, number_of_keys, key, now, window, limit, member):
        assert number_of_keys == 1
        now = float(now)
        values = self.windows.setdefault(key, [])
        values[:] = [(stamp, item) for stamp, item in values if stamp > now - int(window)]
        if len(values) >= int(limit):
            retry = max(1, int(window) - int(now - values[0][0]))
            return [0, 0, retry, len(values)]
        values.append((now, member))
        return [1, int(limit) - len(values), 0, len(values)]


def test_policy_for_authentication_and_chat_routes():
    login = policy_for_request("POST", "/api/v1/auth/login")
    register = policy_for_request("POST", "/api/v1/auth/register")
    chat = policy_for_request("POST", "/api/v1/chat/conversations/1/messages")
    assert (login.limit, login.window_seconds, login.identity_scope) == (10, 900, "ip")
    assert (register.limit, register.window_seconds) == (5, 3600)
    assert (chat.limit, chat.window_seconds, chat.identity_scope) == (30, 60, "user")


def test_policy_for_resource_endpoints_and_health_exemption():
    assets = policy_for_request("GET", "/api/v1/assets")
    assert assets.name == "security-resource-read"
    assert assets.limit == 60
    assert policy_for_request("GET", "/health") is None


def test_rate_limit_key_does_not_expose_identity():
    policy = RateLimitPolicy("auth-login", 10, 900, "ip")
    key = _redis_key(policy, "ip:203.0.113.10")
    assert "203.0.113.10" not in key
    assert key.startswith("cyberpulse:ratelimit:auth-login:")


def test_sliding_window_blocks_after_policy_limit():
    async def run():
        fake = FakeRedis()
        policy = RateLimitPolicy("unit-test", 2, 60, "ip")
        first = await consume(fake, "test-key", policy, now=1000, member="one")
        second = await consume(fake, "test-key", policy, now=1001, member="two")
        third = await consume(fake, "test-key", policy, now=1002, member="three")
        assert first[0] is True and first[1] == 1
        assert second[0] is True and second[1] == 0
        assert third[0] is False and third[1] == 0 and third[2] > 0
    asyncio.run(run())
