import random
import pytest
from rsa_slicer.parser import parse_challenge_file
from rsa_slicer.rsa_core import (
    bytes_to_int,
    decrypt_int,
    egcd,
    encrypt_int,
    gen_rsa_key,
    int_to_bytes,
    iroot,
    is_probable_prime,
    modinv,
    sign_int,
    verify_int,
)


def test_egcd_and_modinv():
    g, x, y = egcd(30, 12)
    assert g == 6
    assert 30 * x + 12 * y == g

    inv = modinv(17, 3120)
    assert (17 * inv) % 3120 == 1

    with pytest.raises(ValueError):
        modinv(6, 12)


def test_iroot():
    assert iroot(16, 2) == (4, True)
    assert iroot(17, 2) == (4, False)
    assert iroot(27, 3) == (3, True)
    assert iroot(28, 3) == (3, False)
    assert iroot(0, 3) == (0, True)


def test_is_probable_prime():
    assert is_probable_prime(2)
    assert is_probable_prime(101)
    assert is_probable_prime(1_000_000_007)
    assert not is_probable_prime(1)
    assert not is_probable_prime(91)
    assert not is_probable_prime(1_000_000_009 * 13)


def test_rsa_encrypt_decrypt_and_sign():
    random.seed(42)
    key = gen_rsa_key(bits=256)
    msg = b"kryptos_core_test"
    m = bytes_to_int(msg)

    ct = encrypt_int(m, key["e"], key["n"])
    pt = int_to_bytes(decrypt_int(ct, key["d"], key["n"]))
    assert pt == msg

    sig = sign_int(m, key["d"], key["n"])
    assert verify_int(m, sig, key["e"], key["n"])
    assert not verify_int(m + 1, sig, key["e"], key["n"])


def test_parser_decimal_hex_and_numbered_keys(tmp_path):
    f = tmp_path / "challenge.txt"
    f.write_text(
        "# sample comment\n"
        "n1 = 0x10001\n"
        "n2 = 123_456\n"
        "e = 3\n"
        "ct1 = 10\n"
        "ct2 = 20\n"
        'known_prefix = "kryptos{"\n',
        encoding="utf-8",
    )
    data = parse_challenge_file(f)
    assert data.n == 0x10001
    assert data.e == 3
    assert data.c == 10
    assert data.n_list == [0x10001, 123456]
    assert data.c_list == [10, 20]
    assert data.known_prefix == b"kryptos{"


def test_parser_rejects_bad_input(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("n = __import__('os').system('echo hi')\ne = 65537\n", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_challenge_file(bad)

    missing = tmp_path / "missing.txt"
    missing.write_text("n = 12345\n", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_challenge_file(missing)
