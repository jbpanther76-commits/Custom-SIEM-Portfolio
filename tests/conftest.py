"""Test-only Flask configuration."""

import os
import secrets

os.environ["SIEM_SECRET_KEY"] = secrets.token_hex(32)
