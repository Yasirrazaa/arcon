"""Two-Person Rule (4-Eyes) Break-Glass Governance (Phase 12.4)."""
from __future__ import annotations

import hmac
from typing import Any

def verify_dual_signatures(
    payload: bytes,
    sig1: str, secret1: str,
    sig2: str, secret2: str
) -> bool:
    """Mandate dual administrative cryptographic signatures for emergency actions."""
    if not sig1 or not sig2 or sig1 == sig2:
        return False
    
    import hashlib
    h1 = hmac.new(secret1.encode(), payload, hashlib.sha256).hexdigest()
    h2 = hmac.new(secret2.encode(), payload, hashlib.sha256).hexdigest()
    
    return hmac.compare_digest(h1, sig1) and hmac.compare_digest(h2, sig2)

def require_4_eyes(request_headers: dict[str, str], admin_secrets: list[str], payload: bytes) -> bool:
    """Check if the request headers carry two valid Admin signatures."""
    sig1 = request_headers.get("X-Admin-Sig-1", "")
    sig2 = request_headers.get("X-Admin-Sig-2", "")
    if not sig1 or not sig2:
        return False
        
    valid = 0
    for secret in admin_secrets:
        h = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        if hmac.compare_digest(h, sig1) or hmac.compare_digest(h, sig2):
            valid += 1
            
    return valid >= 2
