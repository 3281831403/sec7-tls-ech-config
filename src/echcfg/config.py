"""Encrypted ClientHello configuration list handling.

A configuration list is a two byte total length followed by one or more
ECHConfig structures.  Each structure carries a version, a two byte body
length, a one byte config id, a KEM identifier, a length prefixed public key,
a length prefixed list of (KDF, AEAD) suites, the maximum inner name length,
the outer public name and an extension block.

Every declared length is authoritative: the bytes it spans must end exactly
where the next field starts (or at the end of the enclosing structure), so a
truncated or padded input is rejected instead of being silently accepted.
"""

from __future__ import annotations

import string

ECH_VERSION = 0xFE0D
KEM_X25519 = 0x0020
KEM_P256 = 0x0010
KDF_HKDF_SHA256 = 0x0001
AEAD_AES128_GCM = 0x0001
AEAD_CHACHA20_POLY1305 = 0x0003

MAX_NAME = 253
MAX_LABEL = 63
PUBLIC_KEY_LENGTHS = (32, 65)
_ERROR = "invalid ech configuration"
_ALPHABET = set(string.ascii_lowercase + string.digits + "-")


def _u16(value):
    number = int(value)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(2, "big")


def _u8(value):
    number = int(value)
    if not 0 <= number <= 0xFF:
        raise ValueError(_ERROR)
    return bytes([number])


def _suites_bytes(suites):
    out = b""
    for kdf, aead in suites:
        out += _u16(kdf) + _u16(aead)
    if not out:
        raise ValueError(_ERROR)
    if len(out) % 4:
        raise ValueError(_ERROR)
    return out


def validate_public_name(name):
    """Return the outer public name once it is a plain lower case DNS name."""
    if not isinstance(name, str):
        raise ValueError(_ERROR)
    try:
        raw = name.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(_ERROR) from None
    if not 1 <= len(raw) <= MAX_NAME:
        raise ValueError(_ERROR)
    labels = name.split(".")
    if len(labels) < 2:
        raise ValueError(_ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(_ERROR)
        if not set(label) <= _ALPHABET:
            raise ValueError(_ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(_ERROR)
    return name


def encode_config(config):
    """Encode one ECHConfig, including its version and body length."""
    version = _u16(config["version"])
    config_id = _u8(config["config_id"])
    kem_id = _u16(config["kem_id"])
    suites = _suites_bytes(config["cipher_suites"])
    name = validate_public_name(config["public_name"]).encode("ascii")
    max_name = int(config["maximum_name_length"])
    if not 1 <= max_name <= 255:
        raise ValueError(_ERROR)
    public_key = bytes(config["public_key"])
    if len(public_key) not in PUBLIC_KEY_LENGTHS:
        raise ValueError(_ERROR)
    extensions = bytes(config.get("extensions", b""))
    body = (
        config_id
        + kem_id
        + _u16(len(public_key))
        + public_key
        + _u16(len(suites))
        + suites
        + bytes([max_name])
        + bytes([len(name)])
        + name
        + _u16(len(extensions))
        + extensions
    )
    return version + _u16(len(body)) + body


def parse_config(raw):
    """Parse one ECHConfig; every length must agree with the bytes present."""
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError(_ERROR)
    version = int.from_bytes(data[:2], "big")
    length = int.from_bytes(data[2:4], "big")
    body = data[4:]
    # The body length must cover exactly the bytes that follow it.
    if length != len(body):
        raise ValueError(_ERROR)
    if len(body) < 3:
        raise ValueError(_ERROR)
    config_id = body[0]
    kem_id = int.from_bytes(body[1:3], "big")
    pos = 3
    if pos + 2 > len(body):
        raise ValueError(_ERROR)
    pk_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    if pk_len not in PUBLIC_KEY_LENGTHS:
        raise ValueError(_ERROR)
    if pos + pk_len > len(body):
        raise ValueError(_ERROR)
    public_key = body[pos : pos + pk_len]
    pos += pk_len
    if pos + 2 > len(body):
        raise ValueError(_ERROR)
    suites_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    if suites_len == 0 or suites_len % 4:
        raise ValueError(_ERROR)
    if pos + suites_len > len(body):
        raise ValueError(_ERROR)
    suites = []
    end = pos + suites_len
    while pos < end:
        suites.append(
            (
                int.from_bytes(body[pos : pos + 2], "big"),
                int.from_bytes(body[pos + 2 : pos + 4], "big"),
            )
        )
        pos += 4
    if pos + 1 > len(body):
        raise ValueError(_ERROR)
    max_name = body[pos]
    pos += 1
    if pos + 1 > len(body):
        raise ValueError(_ERROR)
    name_len = body[pos]
    pos += 1
    if name_len == 0 or pos + name_len > len(body):
        raise ValueError(_ERROR)
    try:
        public_name = body[pos : pos + name_len].decode("ascii")
    except UnicodeDecodeError:
        raise ValueError(_ERROR) from None
    pos += name_len
    if pos + 2 > len(body):
        raise ValueError(_ERROR)
    ext_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    # The extension length must leave the cursor exactly at the body tail.
    if pos + ext_len != len(body):
        raise ValueError(_ERROR)
    extensions = body[pos : pos + ext_len]
    return {
        "version": version,
        "config_id": config_id,
        "kem_id": kem_id,
        "public_key": public_key,
        "cipher_suites": suites,
        "maximum_name_length": max_name,
        "public_name": public_name,
        "extensions": extensions,
    }


def encode_config_list(configs):
    """Encode a non empty sequence of configs, preserving their order."""
    items = list(configs)
    if not items:
        raise ValueError(_ERROR)
    body = b"".join(encode_config(config) for config in items)
    return _u16(len(body)) + body


def parse_config_list(raw):
    """Parse a configuration list; ids must be unique and framing exact."""
    data = bytes(raw)
    if len(data) < 2:
        raise ValueError(_ERROR)
    total = int.from_bytes(data[:2], "big")
    # The total must equal the bytes that follow it, no more and no less.
    if total != len(data) - 2:
        raise ValueError(_ERROR)
    configs = []
    seen = set()
    pos = 2
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError(_ERROR)
        length = int.from_bytes(data[pos + 2 : pos + 4], "big")
        end = pos + 4 + length
        if end > len(data):
            raise ValueError(_ERROR)
        config = parse_config(data[pos:end])
        if config["config_id"] in seen:
            raise ValueError(_ERROR)
        seen.add(config["config_id"])
        configs.append(config)
        pos = end
    if not configs:
        raise ValueError(_ERROR)
    return configs


def _copy_config(config):
    copy = dict(config)
    if "cipher_suites" in copy:
        copy["cipher_suites"] = list(copy["cipher_suites"])
    return copy


def select_config(configs, kem_id, kdf_id, aead_id):
    """Return the first config of the advertised version matching all three."""
    kem = int(kem_id)
    suite = (int(kdf_id), int(aead_id))
    for config in configs:
        if config.get("version") != ECH_VERSION:
            continue
        if config.get("kem_id") != kem:
            continue
        if suite not in list(config.get("cipher_suites", ())):
            continue
        return _copy_config(config)
    raise ValueError(_ERROR)


def build_retry_configs(configs):
    """Re-advertise the usable configs, in their original order."""
    usable = [config for config in configs if config.get("version") == ECH_VERSION]
    if not usable:
        raise ValueError(_ERROR)
    return encode_config_list(usable)


def open_client_hello(raw, kem_id, kdf_id, aead_id):
    """Run parse, select, policy and settle; every failure rolls back."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "config_id": None,
        "config": None,
        "retry_configs": None,
    }
    try:
        configs = parse_config_list(raw)
    except (ValueError, TypeError):
        result["reason"] = "malformed"
        return result
    result["stage"] = "select"
    try:
        chosen = select_config(configs, kem_id, kdf_id, aead_id)
    except ValueError:
        try:
            retry = build_retry_configs(configs)
        except ValueError:
            result["reason"] = "no_config"
            return result
        result["state"] = "retry"
        result["reason"] = "no_shared_config"
        result["retry_configs"] = retry
        return result
    result["stage"] = "policy"
    if int(chosen["config_id"]) == 0:
        result["reason"] = "reserved_config_id"
        return result
    try:
        validate_public_name(chosen["public_name"])
    except ValueError:
        result["reason"] = "public_name"
        return result
    if int(chosen["maximum_name_length"]) < 1:
        result["reason"] = "name_length"
        return result
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["config_id"] = int(chosen["config_id"])
    result["config"] = chosen
    return result
