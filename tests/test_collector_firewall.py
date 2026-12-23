import pytest

from deploy.recovery import check_collector_firewall as firewall


A = "192.0.2.10"
B = "192.0.2.20"
C = "192.0.2.30"

ALLOWED = [A, B]

VALID = """
table inet siem_mtls {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "wlan0" tcp dport { 5000, 9999 } counter drop
        iifname "wlan0" ip saddr { 192.0.2.10, 192.0.2.20 } tcp dport 10003 counter accept
        iifname "wlan0" tcp dport 10003 counter drop
        iifname != { "lo", "wlan0" } tcp dport 10003 counter drop
    }
}
"""

ALLOW_RULE = (
    'iifname "wlan0" ip saddr '
    '{ 192.0.2.10, 192.0.2.20 } '
    'tcp dport 10003 counter accept'
)

DROP_RULE = 'iifname "wlan0" tcp dport 10003 counter drop'

LEGACY_RULE = (
    'iifname "wlan0" tcp dport '
    '{ 5000, 9999 } counter drop'
)

OTHER_INTERFACE_RULE = (
    'iifname != { "lo", "wlan0" } '
    'tcp dport 10003 counter drop'
)


@pytest.mark.parametrize(
    "rules",
    [
        VALID,
        VALID.replace(
            "counter",
            "counter packets 123 bytes 4567",
        ),
        "\n\n" + VALID.replace(
            "    ", "\t"
        ) + "\n\n",
    ],
    ids=[
        "valid_policy",
        "changing_counters",
        "whitespace_normalization",
    ],
)
def test_valid_firewall(rules):
    assert firewall.verify_firewall(
        rules, ALLOWED
    ) is True


@pytest.mark.parametrize(
    "rules",
    [
        VALID.replace(ALLOW_RULE, ""),
        VALID.replace(
            ALLOW_RULE,
            ALLOW_RULE + "\n" + DROP_RULE.replace(
                "drop", "accept"
            ),
        ),
        VALID.replace(B, C),
        VALID.replace(
            f"{A}, {B}", f"{B}, {A}"
        ),
        VALID.replace("10003", "10004"),
        VALID.replace('iifname "wlan0" ', "", 1),
        VALID.replace(
            DROP_RULE,
            DROP_RULE.replace("drop", "accept"),
        ),
        VALID.replace("filter - 10", "filter - 5"),
        VALID.replace("policy accept", "policy drop"),
        VALID.replace(
            ALLOW_RULE + "\n        " + DROP_RULE,
            DROP_RULE + "\n        " + ALLOW_RULE,
        ),
        VALID.replace(LEGACY_RULE, ""),
        VALID.replace(OTHER_INTERFACE_RULE, ""),
        VALID.replace(
            OTHER_INTERFACE_RULE,
            OTHER_INTERFACE_RULE + "\n        counter accept",
        ),
        VALID.replace("siem_mtls", "unexpected_table"),
        VALID.replace("chain input", "chain unexpected"),
        VALID.replace("counter ", "", 1),
    ],
    ids=[
        "missing_allow_rule",
        "additional_allow_rule",
        "unexpected_source_address",
        "reordered_source_addresses",
        "wrong_collector_port",
        "missing_interface_restriction",
        "drop_changed_to_accept",
        "changed_chain_priority",
        "changed_chain_policy",
        "reordered_firewall_rules",
        "missing_legacy_port_protection",
        "missing_interface_protection",
        "unexpected_extra_rule",
        "wrong_table",
        "wrong_chain",
        "missing_counter",
    ],
)
def test_unexpected_firewall_rejected(rules):
    assert rules != VALID

    assert firewall.verify_firewall(
        rules, ALLOWED
    ) is False


@pytest.mark.parametrize(
    "rules",
    [None, "", "   \n", 123],
)
def test_invalid_firewall_input(rules):
    assert firewall.verify_firewall(
        rules, ALLOWED
    ) is False


@pytest.mark.parametrize(
    "addresses",
    [
        None,
        A,
        {A, B},
        [],
        [A],
        [A, B, C],
        [A, A],
        [A, 123],
        [A, "invalid"],
        [A, "0.0.0.0"],
        [A, "127.0.0.1"],
        [A, "224.0.0.1"],
        [A, "169.254.1.1"],
        [A, "255.255.255.255"],
        [A, "::1"],
        [A, "192.0.2.0/24"],
    ],
)
def test_invalid_address_configuration(addresses):
    with pytest.raises(ValueError):
        firewall.build_expected(addresses)

    assert firewall.verify_firewall(
        VALID, addresses
    ) is False


@pytest.mark.parametrize(
    "rules,expected_code",
    [
        (VALID, 0),
        (VALID.replace(B, C), 1),
    ],
)
def test_firewall_cli(
    monkeypatch, capsys, rules, expected_code
):
    import io
    import sys

    monkeypatch.setattr(
        sys, "argv",
        ["check_collector_firewall.py", A, B],
    )

    monkeypatch.setattr(
        sys, "stdin", io.StringIO(rules)
    )

    assert firewall.main() == expected_code

    output = capsys.readouterr().out

    assert (
        f"SIEM firewall verification: {expected_code == 0}"
        in output
    )
