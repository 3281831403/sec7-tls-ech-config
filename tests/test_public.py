"""Public smoke tests for ECH configuration handling."""

from __future__ import annotations

import pytest

from echcfg import (
    KEM_P256,
    KEM_X25519,
    encode_config,
    encode_config_list,
    open_client_hello,
    parse_config,
    parse_config_list,
    select_config,
    validate_public_name,
)


def raw_config(
    config_id=1,
    kem=KEM_X25519,
    key=b"\x11" * 32,
    suites=((1, 1),),
    suites_raw=None,
    max_name=64,
    name=b"outer.example",
    ext=b"",
    stray=b"",
    version=0xFE0D,
):
    """Assemble one ECHConfig from scratch, independently of the package."""
    if suites_raw is None:
        suites_raw = b"".join(
            k.to_bytes(2, "big") + a.to_bytes(2, "big") for k, a in suites
        )
    body = (
        bytes([config_id])
        + kem.to_bytes(2, "big")
        + len(key).to_bytes(2, "big")
        + key
        + len(suites_raw).to_bytes(2, "big")
        + suites_raw
        + bytes([max_name])
        + bytes([len(name)])
        + name
        + len(ext).to_bytes(2, "big")
        + ext
        + stray
    )
    return version.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def raw_list(*configs):
    body = b"".join(configs)
    return len(body).to_bytes(2, "big") + body


def a_config(config_id=4, **overrides):
    values = {
        "version": 0xFE0D,
        "config_id": config_id,
        "kem_id": KEM_X25519,
        "public_key": b"\x22" * 32,
        "cipher_suites": [(1, 1), (1, 3)],
        "maximum_name_length": 96,
        "public_name": "outer.example",
        "extensions": b"",
    }
    values.update(overrides)
    return values


def test_config_framing_round_trip() -> None:
    raw = encode_config(a_config())
    assert raw[0:2] == b"\xfe\x0d"
    assert int.from_bytes(raw[2:4], "big") == len(raw) - 4
    parsed = parse_config(raw)
    assert parsed["config_id"] == 4
    assert parsed["cipher_suites"] == [(1, 1), (1, 3)]
    assert parsed["public_name"] == "outer.example"
    with pytest.raises(ValueError):
        parse_config(raw + b"\x00")


def test_config_list_requires_exact_framing_and_unique_ids() -> None:
    raw = raw_list(raw_config(config_id=1), raw_config(config_id=2))
    assert [item["config_id"] for item in parse_config_list(raw)] == [1, 2]
    with pytest.raises(ValueError):
        parse_config_list(raw + b"\x00")
    duplicate = raw_list(raw_config(config_id=1), raw_config(config_id=1))
    with pytest.raises(ValueError):
        parse_config_list(duplicate)


def test_key_and_suite_length_rules() -> None:
    with pytest.raises(ValueError):
        encode_config(a_config(public_key=b"\x33" * 31))
    with pytest.raises(ValueError):
        parse_config(raw_config(key=b"\x33" * 31))
    with pytest.raises(ValueError):
        parse_config(raw_config(suites_raw=b"\x00\x01"))
    with pytest.raises(ValueError):
        parse_config(raw_config(suites_raw=b""))


def test_selection_prefers_first_matching_config() -> None:
    configs = [
        parse_config(raw_config(config_id=3, suites=((1, 1), (1, 3)))),
        parse_config(raw_config(config_id=9, suites=((1, 1), (1, 3)))),
    ]
    assert select_config(configs, KEM_X25519, 1, 1)["config_id"] == 3
    assert select_config(configs, KEM_X25519, 1, 3)["config_id"] == 3
    with pytest.raises(ValueError):
        select_config(configs, KEM_P256, 1, 1)
    with pytest.raises(ValueError):
        select_config(configs, KEM_X25519, 1, 2)


def test_public_name_and_reserved_config_id() -> None:
    for bad in ("Outer.Example", "outer.example.", "localhost", "outer..example"):
        with pytest.raises(ValueError):
            validate_public_name(bad)
    assert validate_public_name("edge.outer.example") == "edge.outer.example"
    reserved = raw_list(raw_config(config_id=0))
    rejected = open_client_hello(reserved, KEM_X25519, 1, 1)
    assert rejected["state"] == "rejected"
    assert rejected["config_id"] is None
    accepted = open_client_hello(
        raw_list(raw_config(config_id=4, suites=((1, 1),))), KEM_X25519, 1, 1
    )
    assert accepted["state"] == "accepted"
    assert accepted["config_id"] == 4
    assert accepted["stage"] == "settle"