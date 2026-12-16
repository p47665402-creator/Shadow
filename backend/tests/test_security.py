"""Security core tests: hashing, JWT round-trip, tamper detection, rate limiting."""


def test_password_hash_roundtrip():
    from app.security import hash_password, verify_password

    stored = hash_password("S3cure-Passphrase!")
    assert stored.startswith("pbkdf2_sha256$")
    assert verify_password("S3cure-Passphrase!", stored)
    assert not verify_password("wrong", stored)


def test_jwt_roundtrip_and_tamper():
    from app.security import create_access_token, decode_access_token

    token = create_access_token("alice", 42, "admin")
    payload = decode_access_token(token)
    assert payload and payload["sub"] == "alice" and payload["uid"] == 42
    forged = token[:-4] + "AAAA"
    assert decode_access_token(forged) is None
    assert decode_access_token("garbage.token.here") is None


def test_expired_token_rejected():
    from datetime import timedelta

    import app.security as sec
    from app.config import settings

    real = settings.ACCESS_TOKEN_EXPIRE_MINUTES
    settings.ACCESS_TOKEN_EXPIRE_MINUTES = -1
    token = sec.create_access_token("bob", 1, "analyst")
    settings.ACCESS_TOKEN_EXPIRE_MINUTES = real
    assert sec.decode_access_token(token) is None


def test_rate_limiter():
    from app.security import rate_limiter

    assert rate_limiter.check("t", "k", limit=3, window_seconds=60)
    assert rate_limiter.check("t", "k", limit=3, window_seconds=60)
    assert rate_limiter.check("t", "k", limit=3, window_seconds=60)
    assert not rate_limiter.check("t", "k", limit=3, window_seconds=60)
