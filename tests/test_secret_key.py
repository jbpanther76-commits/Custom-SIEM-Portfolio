"""Regression tests for Flask secret-key security."""

import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "secret,should_succeed",
    [
        (None, False),
        ("dev-only-change-me", False),
        ("a" * 20, False),
        (secrets.token_hex(32), True),
    ],
    ids=[
        "missing-secret-rejected",
        "development-secret-rejected",
        "short-secret-rejected",
        "strong-secret-accepted",
    ],
)
def test_flask_secret_key_validation(secret, should_succeed):
    """Flask must reject insecure secret-key configurations."""

    env = os.environ.copy()
    env.pop("SIEM_SECRET_KEY", None)

    if secret is not None:
        env["SIEM_SECRET_KEY"] = secret

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from web.app import app; "
            "assert app.secret_key; "
            "print('APP_IMPORT_OK')",
        ],
        env=env,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    if should_succeed:
        assert result.returncode == 0
        assert "APP_IMPORT_OK" in result.stdout
    else:
        assert result.returncode != 0
        assert "RuntimeError" in result.stderr
        assert "SIEM_SECRET_KEY" in result.stderr
