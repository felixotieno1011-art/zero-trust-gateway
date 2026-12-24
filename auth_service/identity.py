"""Signed identity between the gateway and backends (Ed25519).

The gateway holds the private key. Backends hold only the public key, so they
can check a signature but never create one.

Generate a key pair: python -m auth_service.identity
"""
import base64
import json
import os
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from starlette.responses import JSONResponse

HEADER = "x-gateway-identity"
TTL_SECONDS = 30


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def _key_bytes(name: str) -> bytes:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"{name} is not set")
    return base64.urlsafe_b64decode(value)


def load_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_key_bytes("GATEWAY_SIGNING_KEY"))


def load_public_key() -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_key_bytes("GATEWAY_PUBLIC_KEY"))


def generate_keys() -> tuple:
    key = Ed25519PrivateKey.generate()
    return _encode(key.private_bytes_raw()), _encode(key.public_key().public_bytes_raw())


def sign(user_id: str, email: str, audience: str, ttl: int = TTL_SECONDS) -> str:
    claims = {"sub": user_id, "email": email, "aud": audience, "exp": int(time.time()) + ttl}
    payload = json.dumps(claims).encode()
    return f"{_encode(payload)}.{_encode(load_private_key().sign(payload))}"


def verify(token: str, audience: str, key: Ed25519PublicKey) -> dict:
    try:
        payload_part, signature_part = token.split(".")
        payload = base64.urlsafe_b64decode(payload_part)
        key.verify(base64.urlsafe_b64decode(signature_part), payload)
    except (ValueError, InvalidSignature):
        raise ValueError("invalid gateway identity") from None
    claims = json.loads(payload)
    if claims["aud"] != audience or claims["exp"] <= time.time():
        raise ValueError("invalid gateway identity")
    return claims


class IdentityMiddleware:
    """For backends: reject anything the gateway did not sign for this service."""

    def __init__(self, app, audience: str):
        self.app = app
        self.audience = audience
        self.key = load_public_key()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan" or scope.get("path") == "/health":
            return await self.app(scope, receive, send)

        token = dict(scope["headers"]).get(HEADER.encode(), b"").decode("latin-1")
        try:
            claims = verify(token, self.audience, self.key)
        except ValueError as exc:
            response = JSONResponse({"error": str(exc)}, status_code=401)
            return await response(scope, receive, send)

        # Take identity from the signature, never from the plain headers
        headers = [h for h in scope["headers"] if h[0] not in (b"x-user-id", b"x-user-email")]
        headers.append((b"x-user-id", claims["sub"].encode()))
        headers.append((b"x-user-email", claims["email"].encode()))
        await self.app({**scope, "headers": headers}, receive, send)


if __name__ == "__main__":
    private, public = generate_keys()
    print(f"GATEWAY_SIGNING_KEY={private}")
    print(f"GATEWAY_PUBLIC_KEY={public}")
