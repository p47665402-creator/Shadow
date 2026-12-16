"""Password Security Lab tests: evaluation, common passwords, hashes, policy."""


def test_common_password_flagged():
    from app.services.password_lab import evaluate_password

    result = evaluate_password("123456")
    assert result["label"] in ("weak", "critical")
    assert any("common-password" in issue for issue in result["issues"])


def test_strong_passphrase_scores_high():
    from app.services.password_lab import evaluate_password

    result = evaluate_password("CorrectHorseBatteryStaple!42")
    assert result["label"] in ("strong", "fair")
    assert result["entropy_bits"] > 60


def test_keyboard_sequence_detected():
    from app.services.password_lab import evaluate_password

    result = evaluate_password("Azerty123456!")
    assert any("keyboard" in i for i in result["issues"])


def test_batch_check_masks_passwords():
    from app.services.password_lab import batch_check

    out = batch_check(["secret-password-99", "123456"])
    assert all("secret-password-99" not in str(item) for item in out["results"])
    assert out["total"] == 2


def test_hash_comparison_flags_md5():
    from app.services.password_lab import compare_hashes

    out = compare_hashes("test-string-not-a-credential")
    algos = {row["algorithm"] for row in out["hashes"]}
    assert {"md5", "sha1", "sha256"} <= algos
    assert "BROKEN" in out["verdicts"]["md5"]


def test_policy_generation_respects_constraints():
    from app.services.password_lab import generate_policy

    out = generate_policy(length=20)
    assert len(out["example_password"]) == 20
    assert any(c.isupper() for c in out["example_password"])
    assert any(c.isdigit() for c in out["example_password"])
