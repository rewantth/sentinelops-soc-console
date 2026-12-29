"""Unit tests for the pure helper functions in app.py."""

from app import (
    PLACEHOLDER_API_KEYS,
    format_duration,
    parse_datetime,
    seconds_between,
    sigma_keywords,
    tactic_slug,
)


def test_format_duration():
    assert format_duration(0) == "00:00:00"
    assert format_duration(59) == "00:00:59"
    assert format_duration(3661) == "01:01:01"
    assert format_duration(-5) == "00:00:00"  # clamps negatives
    assert format_duration(None) == "00:00:00"


def test_tactic_slug():
    assert tactic_slug("TA0001 Initial Access") == "initial_access"
    assert tactic_slug("Credential Access") == "credential_access"
    assert tactic_slug("") == "unclassified"
    assert tactic_slug(None) == "unclassified"


def test_sigma_keywords_filters_noise():
    log = "2026-01-01 fw-edge-01 auth: repeated failed login user=admin src=10.0.0.1 action=blocked"
    kws = sigma_keywords(log)
    assert len(kws) <= 3
    # Stop-words and IP addresses must be excluded.
    assert "action" not in kws
    assert "10.0.0.1" not in kws


def test_sigma_keywords_fallback():
    assert sigma_keywords("") == ["suspicious", "security", "alert"]


def test_parse_datetime_handles_both_formats():
    assert parse_datetime("2026-01-01 12:00:00") is not None
    assert parse_datetime("2026-01-01T12:00:00Z") is not None
    assert parse_datetime("") is None
    assert parse_datetime(None) is None


def test_seconds_between():
    assert seconds_between("2026-01-01 12:00:00", "2026-01-01 12:01:00") == 60
    # End before start -> None (never negative durations).
    assert seconds_between("2026-01-01 12:01:00", "2026-01-01 12:00:00") is None


def test_placeholder_keys_cover_env_example():
    # The placeholder shipped in .env.example must be recognised as "unset".
    assert "your_api_key_here" in PLACEHOLDER_API_KEYS
    assert "" in PLACEHOLDER_API_KEYS
