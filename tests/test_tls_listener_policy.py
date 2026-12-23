"""Offline tests for the TLS collector's listener security policy."""

import ast
import os
from pathlib import Path
from unittest.mock import patch

import pytest


COLLECTOR = (
    Path(__file__).resolve().parents[1]
    / "collector/tls_event_collector.py"
)


@pytest.mark.parametrize(
    "environment, expected",
    [
        ({}, "127.0.0.1"),
        ({"SIEM_TLS_LISTEN_HOST": "192.168.253.102"}, None),
        ({
            "SIEM_TLS_LISTEN_HOST": "192.168.253.102",
            "SIEM_TLS_ALLOW_LAN": "yes",
        }, "192.168.253.102"),
        ({
            "SIEM_TLS_LISTEN_HOST": "0.0.0.0",
            "SIEM_TLS_ALLOW_LAN": "yes",
        }, None),
        ({
            "SIEM_TLS_LISTEN_HOST": "8.8.8.8",
            "SIEM_TLS_ALLOW_LAN": "yes",
        }, None),
    ],
)
def test_tls_listener_policy(environment, expected):
    tree = ast.parse(COLLECTOR.read_text(encoding="utf-8"))

    index = next(
        i for i, node in enumerate(tree.body)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name)
            and target.id == "LISTEN_HOST"
            for target in node.targets
        )
    )

    assert isinstance(tree.body[index + 1], ast.If)

    code = compile(
        ast.fix_missing_locations(
            ast.Module(
                body=tree.body[index:index + 2],
                type_ignores=[],
            )
        ),
        str(COLLECTOR),
        "exec",
    )

    with patch.dict(os.environ, environment, clear=True):
        scope = {"os": os}

        try:
            exec(code, scope)
            actual = scope["LISTEN_HOST"]
        except SystemExit:
            actual = None

    assert actual == expected
