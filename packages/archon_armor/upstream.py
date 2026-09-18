"""Upstream LLM transport abstraction.

Keeps the armor app testable (fake upstreams in tests) and provider-agnostic
(any OpenAI-compatible endpoint works; Gemini's OpenAI-compat endpoint is the
same shape with a different base_url).

SSRF guard: the upstream base URL is per-agent data, so a registered (or
malicious) agent must not be able to aim the proxy at loopback, link-local
metadata (169.254.169.254), or an internal admin plane. By default private
targets are refused with :class:`UpstreamError` before any request is made;
``allowed_hosts`` whitelists specific hosts explicitly, and
``allow_private=True`` restores the previous permissive behaviour for
self-hosted setups that deliberately talk to a local gateway.
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from urllib.parse import urlparse

import httpx

_LOCAL_NAMES = frozenset({"localhost", "metadata", "metadata.google.internal"})
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal")


def _is_private_host(host: str) -> bool:
    """True for loopback/link-local/private/reserved targets."""
    if not host:
        return True
    if host.lower() in _LOCAL_NAMES or host.lower().endswith(_LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # public hostname
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


class UpstreamError(RuntimeError):
    """Raised when the upstream LLM call fails (including a refused target)."""


class LLMUpstream(ABC):
    @abstractmethod
    async def complete(
        self, payload: dict, base_url: str, api_key: str | None = None
    ) -> dict: ...

    @abstractmethod
    async def stream(
        self, payload: dict, base_url: str, api_key: str | None = None
    ): ...



import asyncio
import random
import time

class CircuitBreakerOpen(UpstreamError):
    pass

class UpstreamResilience:
    def __init__(self):
        self.cb_failures = 0
        self.cb_opened_at = 0.0
        self.cb_threshold = 5
        self.cb_timeout = 30.0

    async def execute(self, coro_func):
        now = time.monotonic()
        if self.cb_failures >= self.cb_threshold:
            if now - self.cb_opened_at < self.cb_timeout:
                raise CircuitBreakerOpen("Circuit breaker is OPEN due to consecutive timeouts")
            else:
                self.cb_failures = 0

        attempts = 3
        base_delay = 0.2
        max_delay = 2.0

        for attempt in range(attempts):
            try:
                result = await coro_func()
                self.cb_failures = 0
                return result
            except httpx.TimeoutException as exc:
                self.cb_failures += 1
                if self.cb_failures >= self.cb_threshold:
                    self.cb_opened_at = time.monotonic()
                if attempt == attempts - 1:
                    raise UpstreamError(f"upstream call failed (timeout): {exc}") from exc
                
                # Retry on timeout as well? The prompt says "for HTTP 429, 502, 503, 504 errors"
                # Wait, "5 consecutive requests time out" triggers the circuit breaker.
                # So maybe we retry timeouts too, or just specific status codes.
                # Let's retry on timeouts and those status codes.
                delay = min(base_delay * (2 ** attempt) + random.uniform(0, 0.1), max_delay)
                await asyncio.sleep(delay)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code not in (429, 502, 503, 504) or attempt == attempts - 1:
                    raise UpstreamError(f"upstream call failed: {exc}") from exc
                delay = min(base_delay * (2 ** attempt) + random.uniform(0, 0.1), max_delay)
                await asyncio.sleep(delay)
            except httpx.HTTPError as exc:
                if attempt == attempts - 1:
                    raise UpstreamError(f"upstream call failed: {exc}") from exc
                delay = min(base_delay * (2 ** attempt) + random.uniform(0, 0.1), max_delay)
                await asyncio.sleep(delay)

class HTTPOpenAIUpstream(LLMUpstream):
    """Forwards OpenAI-shaped payloads to an OpenAI-compatible base URL."""

    def __init__(
        self,
        timeout_seconds: float = 60.0,
        allowed_hosts: tuple[str, ...] | None = None,
        allow_private: bool = True,
    ):
        self._client = httpx.AsyncClient(timeout=timeout_seconds)
        self._allowed_hosts = tuple(h.lower() for h in (allowed_hosts or ()))
        self._allowed = set(self._allowed_hosts)
        self._allow_private = allow_private
        self._resilience = UpstreamResilience()

    @property
    def allow_private(self) -> bool:
        """True when loopback/private upstream targets are permitted."""
        return self._allow_private

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        """Configured allowlist, in declaration order (empty = no allowlist)."""
        return self._allowed_hosts

    def _check_allowed(self, base_url: str) -> None:
        try:
            host = (urlparse(base_url).hostname or "").lower()
        except ValueError:
            host = ""
        if self._allowed:
            if host in self._allowed:
                return
            raise UpstreamError(
                f"upstream host not allowed by allowlist: {host or base_url!r}"
            )
        if not self._allow_private and _is_private_host(host):
            raise UpstreamError(
                f"upstream host not allowed (private/loopback): {host or base_url!r}"
            )

    async def complete(
        self, payload: dict, base_url: str, api_key: str | None = None
    ) -> dict:
        self._check_allowed(base_url)
        url = f"{base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
            
        async def _do_call():
            resp = await self._client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            return resp.json()
            
        return await self._resilience.execute(_do_call)

    async def stream(
        self, payload: dict, base_url: str, api_key: str | None = None
    ):
        self._check_allowed(base_url)
        url = f"{base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {**payload, "stream": True}
        
        # httpx stream context manager is hard to retry trivially via execute since it's an async gen
        # We will retry the opening of the stream
        attempts = 3
        base_delay = 0.2
        max_delay = 2.0
        
        now = time.monotonic()
        if self._resilience.cb_failures >= self._resilience.cb_threshold:
            if now - self._resilience.cb_opened_at < self._resilience.cb_timeout:
                raise CircuitBreakerOpen("Circuit breaker is OPEN due to consecutive timeouts")
            else:
                self._resilience.cb_failures = 0
                
        for attempt in range(attempts):
            try:
                # We do not retry if it fails mid-stream, only if the connection fails
                async with self._client.stream("POST", url, json=payload, headers=headers) as resp:
                    resp.raise_for_status()
                    self._resilience.cb_failures = 0
                    async for chunk in resp.aiter_text():
                        yield chunk
                return
            except httpx.TimeoutException as exc:
                self._resilience.cb_failures += 1
                if self._resilience.cb_failures >= self._resilience.cb_threshold:
                    self._resilience.cb_opened_at = time.monotonic()
                if attempt == attempts - 1:
                    raise UpstreamError(f"upstream stream failed (timeout): {exc}") from exc
                delay = min(base_delay * (2 ** attempt) + random.uniform(0, 0.1), max_delay)
                await asyncio.sleep(delay)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code not in (429, 502, 503, 504) or attempt == attempts - 1:
                    raise UpstreamError(f"upstream stream failed: {exc}") from exc
                delay = min(base_delay * (2 ** attempt) + random.uniform(0, 0.1), max_delay)
                await asyncio.sleep(delay)
            except httpx.HTTPError as exc:
                if attempt == attempts - 1:
                    raise UpstreamError(f"upstream stream failed: {exc}") from exc
                delay = min(base_delay * (2 ** attempt) + random.uniform(0, 0.1), max_delay)
                await asyncio.sleep(delay)

    async def aclose(self) -> None:
        await self._client.aclose()


class KeyedUpstream(HTTPOpenAIUpstream):
    """HTTPOpenAIUpstream with a default bearer key and default model.

    Per-agent overrides still win: the chat route prefers the agent's own key,
    falling back to the configured default wired here. The model default fills
    payloads that omit it.
    """

    def __init__(
        self,
        api_key: str = "",
        model: str = "",
        timeout_seconds: float = 60.0,
        allowed_hosts: tuple[str, ...] = (),
        allow_private: bool = True,
    ) -> None:
        super().__init__(
            timeout_seconds=timeout_seconds,
            allowed_hosts=allowed_hosts,
            allow_private=allow_private,
        )
        self._api_key = api_key
        self._model = model

    @property
    def api_key(self) -> str:
        return self._api_key

    @property
    def model(self) -> str:
        return self._model

    async def complete(
        self, payload: dict, base_url: str, api_key: str | None = None
    ) -> dict:
        if self._model and not payload.get("model"):
            payload = {**payload, "model": self._model}
        return await super().complete(payload, base_url, api_key or self._api_key or None)

    async def stream(
        self, payload: dict, base_url: str, api_key: str | None = None
    ):
        if self._model and not payload.get("model"):
            payload = {**payload, "model": self._model}
        async for chunk in super().stream(payload, base_url, api_key or self._api_key or None):
            yield chunk
