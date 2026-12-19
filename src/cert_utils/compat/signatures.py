"""Small DER codecs for account signatures and OpenSSL public-key metadata.

No Cryptography/josepy dependency. This is not a general ASN.1 implementation.
"""

import subprocess
from typing import Optional
from typing import Tuple

import psutil
from typing_extensions import Literal

from ..errors import OpenSslError_InvalidKey


def _read(data: bytes, offset: int, tag: int) -> Tuple[bytes, int]:
    if offset + 2 > len(data) or data[offset] != tag:
        raise ValueError("invalid DER tag or truncated value")
    length = data[offset + 1]
    offset += 2
    if length & 128:
        count = length & 127
        if count == 0 or count > 2 or offset + count > len(data):
            raise ValueError("invalid DER length")
        length_end = offset + count
        encoded = data[offset:length_end]
        length = int.from_bytes(encoded, "big")
        if encoded[0] == 0 or length < 128:
            raise ValueError("non-minimal DER length")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return data[offset:end], end


def _encode(tag: int, value: bytes) -> bytes:
    length = len(value)
    size = (length.bit_length() + 7) // 8
    prefix = (
        bytes([length])
        if length < 128
        else bytes([128 | size]) + length.to_bytes(size, "big")
    )
    return bytes([tag]) + prefix + value


def raw_to_der(signature: bytes, width: int) -> bytes:
    """Encode a fixed-width unsigned r||s signature as canonical DER."""
    if width not in (32, 48, 66) or len(signature) != width * 2:
        raise ValueError("invalid standardized EC signature length")
    integers = []
    for part in (signature[:width], signature[width:]):
        part = part.lstrip(b"\x00") or b"\x00"
        if part[0] & 128:
            part = b"\x00" + part
        integers.append(_encode(2, part))
    return _encode(48, b"".join(integers))


def der_to_raw(signature: bytes, width: int) -> bytes:
    """Decode two canonical nonnegative DER integers, rejecting trailing data."""
    if width not in (32, 48, 66) or len(signature) > 2 * width + 10:
        raise ValueError("invalid EC signature size")
    sequence, end = _read(signature, 0, 48)
    if end != len(signature):
        raise ValueError("trailing DER signature data")
    offset = 0
    parts = []
    for _ in range(2):
        part, offset = _read(sequence, offset, 2)
        if not part or part[0] & 128:
            raise ValueError("invalid DER signature integer")
        if len(part) > 1 and part[0] == 0 and not part[1] & 128:
            raise ValueError("non-minimal DER signature integer")
        number = int.from_bytes(part, "big")
        if number.bit_length() > width * 8:
            raise ValueError("EC signature integer exceeds curve width")
        parts.append(number.to_bytes(width, "big"))
    if offset != len(sequence):
        raise ValueError("extra DER signature components")
    return b"".join(parts)


def get_rsa_key_bits(der_bytes: bytes) -> int:
    """Return the RSA modulus size in bits from a DER-encoded public or private key."""

    def read_tlv(data: bytes, offset: int = 0):
        tag = data[offset]
        offset += 1
        first_len = data[offset]
        offset += 1
        if first_len < 0x80:
            length = first_len
        else:
            num_octets = first_len & 0x7F
            length = int.from_bytes(data[offset : offset + num_octets], "big")
            offset += num_octets
        end = offset + length
        return tag, data[offset:end], end

    # Outer SEQUENCE
    tag, seq, _ = read_tlv(der_bytes, 0)
    if tag != 0x30:
        raise ValueError("Not a valid DER SEQUENCE")

    first_tag, first_val, pos = read_tlv(seq, 0)

    # Case 1: PKCS #1 RSAPublicKey -> SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    if first_tag == 0x02 and pos < len(seq):
        second_tag, second_val, pos2 = read_tlv(seq, pos)
        # If pos2 reaches the end, there are only 2 integers (modulus, exponent)
        if second_tag == 0x02 and pos2 == len(seq):
            modulus = int.from_bytes(first_val, "big")
            return modulus.bit_length()

        # Case 2: PKCS #1 RSAPrivateKey -> SEQUENCE { version (0), modulus INTEGER, ... }
        if second_tag == 0x02:
            modulus = int.from_bytes(second_val, "big")
            return modulus.bit_length()

    # Case 3: SPKI Public Key -> SEQUENCE { AlgorithmIdentifier SEQUENCE, subjectPublicKey BIT STRING }
    if first_tag == 0x30:
        next_tag, next_val, next_pos = read_tlv(seq, pos)
        if next_tag == 0x03:  # BIT STRING
            # Strip leading unused-bits byte (0x00), then parse inner PKCS #1 RSAPublicKey
            return get_rsa_key_bits(next_val[1:])

        # Case 4: PKCS #8 PrivateKeyInfo -> SEQUENCE { version, AlgorithmIdentifier, OCTET STRING }
        if next_tag == 0x02:
            _, _, alg_end = read_tlv(seq, pos)
            oct_tag, oct_val, _ = read_tlv(seq, alg_end)
            if oct_tag == 0x04:  # OCTET STRING containing PKCS #1 RSAPrivateKey
                return get_rsa_key_bits(oct_val)

    raise ValueError("Unsupported or non-RSA DER key structure")


def openssl_key_metrics(
    openssl: str, filepath: str
) -> Tuple[Literal["RSA", "EC", "ML_DSA"], int, Optional[int]]:
    """Return [KeyType:str, KeySize, KeyWidth], using only the DER format."""
    # key_type: str
    with psutil.Popen(
        [openssl, "pkey", "-in", filepath, "-pubout", "-outform", "DER"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        key_der, error = proc.communicate()
        if proc.returncode:
            raise OpenSslError_InvalidKey(error.decode("utf8", errors="replace"))
    sequence, end = _read(key_der, 0, 48)
    if end != len(key_der):
        raise ValueError("trailing key data")
    algorithm, _ = _read(sequence, 0, 48)
    oid, offset = _read(algorithm, 0, 6)

    if oid == bytes.fromhex("2a864886f70d010101"):
        # RSA key
        # key_type = "RSA"
        key_size = get_rsa_key_bits(key_der)
        return "RSA", key_size, None

    elif oid == bytes.fromhex("2a8648ce3d0201"):

        # EC key
        # key_type = "EC"
        curve_raw, end = _read(algorithm, offset, 6)
        if end != len(algorithm):
            raise ValueError("unsupported EC parameters")

        supported_curves = {
            bytes.fromhex("2a8648ce3d030107"): "P-256",  # OID 1.2.840.10045.3.1.7
            bytes.fromhex("2b81040022"): "P-384",  # OID 1.3.132.0.34
            bytes.fromhex("2b81040023"): "P-521",  # OID 1.3.132.0.35
        }
        if curve_raw not in supported_curves:
            raise ValueError("unsupported EC curve")

        curve_nist = supported_curves[curve_raw]
        curve_data = {
            "P-256": (256, 32),
            "P-384": (384, 48),
            "P-521": (521, 66),
        }

        key_size, key_width = curve_data[curve_nist]

        return "EC", key_size, key_width

    elif oid == b"`\x86H\x01e\x03\x04\x03\x11":
        return "ML_DSA", 44, None

    else:
        raise ValueError(f"unsupported private key type: oid={oid!r}")
