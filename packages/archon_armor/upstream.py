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
        try:
            resp = await self._client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            raise UpstreamError(f"upstream call failed: {exc}") from exc

    async def stream(
        self, payload: dict, base_url: str, api_key: str | None = None
    ):
        self._check_allowed(base_url)
        url = f"{base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {**payload, "stream": True}
        try:
            async with self._client.stream("POST", url, json=payload, headers=headers) as resp:
                resp.raise_for_status()
                async for chunk in resp.aiter_text():
                    yield chunk
        except httpx.HTTPError as exc:
            raise UpstreamError(f"upstream stream failed: {exc}") from exc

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
