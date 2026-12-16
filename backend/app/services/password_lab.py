"""Password Security Lab: strength evaluation, hash comparisons, policy generation.

Pedagogical and defensive only: no cracking, no credential theft, no online attacks.
"""
import hashlib
import math
import re
import secrets
import string
import time

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "1234567", "111111",
    "1234567890", "123123", "abc123", "1234", "password1", "iloveyou", "000000", "qwerty123",
    "dragon", "monkey", "letmein", "login", "princess", "qwertyuiop", "solo", "passw0rd",
    "starwars", "hello", "freedom", "whatever", "qazwsx", "trustno1", "azerty", "soleil",
    "motdepasse", "motdepasse123", "admin", "admin123", "root", "toor", "welcome", "welcome1",
    "password123", "p@ssw0rd", "azerty123", "1q2w3e4r", "qwe123", "123qwe", "zaq12wsx",
}
KEYBOARD_SEQUENCES = ("qwerty", "azerty", "qwertz", "1234", "12345", "6789", "abcdef", "asdfgh")

CRACK_GUESSSETS = {  # offline guesses/second for pedagogical estimation
    "online_throttled": 100,
    "online_unthrottled": 10_000,
    "offline_bcrypt": 10_000,
    "offline_sha256_gpu": 10_000_000_000,
}


def evaluate_password(password: str) -> dict:
    length = len(password)
    pools = 0
    if re.search(r"[a-z]", password):
        pools += 26
    if re.search(r"[A-Z]", password):
        pools += 26
    if re.search(r"[0-9]", password):
        pools += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pools += 33
    entropy = length * math.log2(pools) if pools else 0.0

    lower = password.lower()
    issues: list[str] = []
    score = 100.0

    if lower in COMMON_PASSWORDS:
        issues.append("Present in common-password lists (cracked instantly).")
        score -= 70
    if length < 12:
        issues.append(f"Too short ({length} chars); NIST SP 800-63B recommends >= 12.")
        score -= (12 - length) * 4
    if not re.search(r"[A-Z]", password) and not re.search(r"[^a-zA-Z0-9]", password):
        issues.append("No uppercase and no symbol: reduced keyspace.")
        score -= 10
    for seq in KEYBOARD_SEQUENCES:
        if seq in lower:
            issues.append(f"Contains keyboard sequence '{seq}'.")
            score -= 20
            break
    if re.search(r"^(.)\1+$", password):
        issues.append("Single repeated character.")
        score -= 40
    if re.search(r"(.{2,})\1", lower):
        issues.append("Contains repeated blocks (e.g. 'abcabc').")
        score -= 15
    if re.match(r"^\d+$", password):
        issues.append("Digits only: trivially brute-forceable.")
        score -= 25
    if re.search(r"(19|20)\d{2}", password):
        issues.append("Contains a year (typical dictionary mutation).")
        score -= 10

    score = max(0.0, min(100.0, score))
    if score >= 85:
        label = "strong"
    elif score >= 60:
        label = "fair"
    elif score >= 30:
        label = "weak"
    else:
        label = "critical"

    estimates = {k: _crack_estimate(entropy, rate) for k, rate in CRACK_GUESSSETS.items()}
    return {
        "length": length,
        "charset_pools": pools,
        "entropy_bits": round(entropy, 1),
        "score": round(score),
        "label": label,
        "issues": issues,
        "time_to_crack_estimates": estimates,
    }


def _crack_estimate(entropy: float, guesses_per_second: float) -> str:
    if entropy <= 0:
        return "instant"
    seconds = (2 ** entropy) / guesses_per_second / 2
    return _humanize(seconds)


def _humanize(seconds: float) -> str:
    if seconds < 1:
        return "instant"
    units = [("year", 31_557_600), ("day", 86_400), ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            return f"{value:,.0f} {'years' if name == 'year' and value > 1 else name + ('s' if value > 1 and name != 'year' else '')}"
    return "instant"


def batch_check(passwords: list[str]) -> dict:
    results = []
    counts = {"critical": 0, "weak": 0, "fair": 0, "strong": 0}
    for pwd in passwords:
        evaluation = evaluate_password(pwd)
        counts[evaluation["label"]] = counts.get(evaluation["label"], 0) + 1
        results.append({"password_masked": _mask(pwd), **evaluation})
    return {
        "total": len(passwords),
        "distribution": counts,
        "results": results,
        "note": "Passwords are masked in storage/outputs; evaluation happens in memory only.",
    }


def _mask(password: str) -> str:
    if len(password) <= 2:
        return "*" * len(password)
    return password[0] + "*" * (len(password) - 2) + password[-1]


def compare_hashes(sample: str) -> dict:
    """Pedagogical comparison of hash algorithms on a sample string (never a real credential)."""
    algorithms = ["md5", "sha1", "sha256", "sha512", "sha3_256"]
    rows = []
    for algo in algorithms:
        try:
            start = time.perf_counter()
            digest = hashlib.new(algo, sample.encode()).hexdigest()
            elapsed_ms = (time.perf_counter() - start) * 1000
            rows.append({"algorithm": algo, "digest": digest, "time_ms": round(elapsed_ms, 4)})
        except (ValueError, TypeError):
            continue
    return {
        "sample_note": "Compare digests of a TEST string. Fast hashes (MD5, SHA-1) are broken for password storage; use Argon2id, scrypt or PBKDF2 with a salt.",
        "hashes": rows,
        "verdicts": {
            "md5": "BROKEN for passwords (collisions, too fast).",
            "sha1": "Deprecated (collision attacks).",
            "sha256": "Fine for integrity, too fast for passwords without a slow KDF.",
            "sha512": "Same as sha256.",
            "sha3_256": "Modern, but still fast; use a memory-hard KDF for passwords.",
            "pbkdf2_sha256": "Acceptable KDF (used by SHADOW X for its own accounts).",
        },
    }


def generate_policy(length: int = 16, require_upper: bool = True, require_digits: bool = True, require_symbols: bool = True) -> dict:
    alphabet = string.ascii_lowercase
    if require_upper:
        alphabet += string.ascii_uppercase
    if require_digits:
        alphabet += string.digits
    if require_symbols:
        alphabet += "!@#$%^&*()-_=+[]{};:,.?"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if ((not require_upper or any(c.isupper() for c in candidate))
                and (not require_digits or any(c.isdigit() for c in candidate))
                and (not require_symbols or any(c in "!@#$%^&*()-_=+[]{};:,.?" for c in candidate))):
            break
    return {
        "policy": {
            "min_length": max(12, length),
            "require_upper": require_upper,
            "require_digits": require_digits,
            "require_symbols": require_symbols,
            "block_common_passwords": True,
            "no_periodic_rotation_if_not_compromised": "NIST SP 800-63B: rotate on evidence of compromise, not on a calendar.",
            "recommend_mfa": True,
        },
        "example_password": candidate,
        "example_entropy_bits": round(length * math.log2(len(alphabet)), 1),
        "note": "Example for documentation only; generate user secrets with a password manager.",
    }
