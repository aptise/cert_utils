# General Utility Functions

# stdlib
import base64
import binascii
import hashlib
import ipaddress
import re
import tempfile
from typing import Iterable
from typing import List
from typing import Tuple
from typing import Union

# pypi
from typing_extensions import Literal

# ==============================================================================

_RE_rn = re.compile(r"\r\n")


# https://github.com/certbot/certbot/blob/master/certbot/certbot/crypto_util.py#L482
#
# Finds one CERTIFICATE stricttextualmsg according to rfc7468#section-3.
# Does not validate the base64text - use crypto.load_certificate.
#
# NOTE: this functions slightly differently as " *?" was added
#       the first two letsencrypt certificates added a trailing space, which may
#       not be compliant with the specification
CERT_PEM_REGEX = re.compile(
    """-----BEGIN CERTIFICATE----- *?\r?
.+?\r?
-----END CERTIFICATE----- *?\r?
""",
    re.DOTALL,  # DOTALL (/s) because the base64text may include newlines
)


# technically we could end in a dot (\.?)
RE_cert_domain = re.compile(
    r"""
^
(?:\*\.)?                       # allow a leading "*.", to denote wildcards
(?:
    [A-Z0-9]                    # the first char MUST be a letter or number
    (?:
        (?:[A-Z0-9-]{0,61}          # inner chars can have a dash
        [A-Z0-9]                    # the last char must be a leter or number
    )?                          # make this optional, to support 1 letter subdomains
    \.
)?
)+                              # one or more components
(?:
    [A-Z]{2,6}
    |
    [A-Z0-9-]{2,}
    (?<!-)                      # doesn't end with a dash
)

$
""",
    re.I | re.X,
)


# https://stackoverflow.com/questions/53497/regular-expression-that-matches-valid-ipv6-addresses

# IPv6 RegEx
RE_ipv6 = re.compile(
    r"""
(
([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|          # 1:2:3:4:5:6:7:8
([0-9a-fA-F]{1,4}:){1,7}:|                         # 1::                              1:2:3:4:5:6:7::
([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|         # 1::8             1:2:3:4:5:6::8  1:2:3:4:5:6::8
([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|  # 1::7:8           1:2:3:4:5::7:8  1:2:3:4:5::8
([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|  # 1::6:7:8         1:2:3:4::6:7:8  1:2:3:4::8
([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|  # 1::5:6:7:8       1:2:3::5:6:7:8  1:2:3::8
([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|  # 1::4:5:6:7:8     1:2::4:5:6:7:8  1:2::8
[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|       # 1::3:4:5:6:7:8   1::3:4:5:6:7:8  1::8
:((:[0-9a-fA-F]{1,4}){1,7}|:)|                     # ::2:3:4:5:6:7:8  ::2:3:4:5:6:7:8 ::8       ::
fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|     # fe80::7:8%eth0   fe80::7:8%1     (link-local IPv6 addresses with zone index)
::(ffff(:0{1,4}){0,1}:){0,1}
((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}
(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|          # ::255.255.255.255   ::ffff:255.255.255.255  ::ffff:0:255.255.255.255  (IPv4-mapped IPv6 addresses and IPv4-translated addresses)
([0-9a-fA-F]{1,4}:){1,4}:
((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}
(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])           # 2001:db8:3:4::192.0.2.33  64:ff9b::192.0.2.33 (IPv4-Embedded IPv6 Address)
)
""",
    re.I | re.X,
)


# IPv4 RegEx
RE_ipv4 = re.compile(
    r"""
((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])
""",
    re.I | re.X,
)


# (RSA, (4096,))
# (EC, ("P-384",))
SUPPORTED_TECHNOLOGIES = Literal["EC", "RSA", "ML-DSA"]
TECHNOLOGY_RETURN_VALUES = Tuple[SUPPORTED_TECHNOLOGIES, Tuple[Union[str, int]]]


# ------------------------------------------------------------------------------


def cleanup_pem_text(pem_text: str) -> str:
    """
    * standardizes newlines;
    * removes trailing spaces;
    * ensures a trailing newline.

    :param pem_text: PEM formatted string
    :type pem_text: str
    :returns: cleaned PEM text
    :rtype: str
    """
    pem_text = _RE_rn.sub("\n", pem_text)
    _pem_text_lines = [i.strip() for i in pem_text.split("\n")]
    _pem_text_lines = [i for i in _pem_text_lines if i]
    pem_text = "\n".join(_pem_text_lines) + "\n"
    return pem_text


def convert_binary_to_hex(input: bytes) -> str:
    """
    the cryptography package surfaces raw binary data
    openssl uses hex encoding, uppercased, with colons
    this function translates the binary to the hex uppercase.
    the colons can be rendered on demand.

    example: isrg-root-x2-cross-signed.pem's authority_key_identifier

        binary (from cryptography)
            y\xb4Y\xe6{\xb6\xe5\xe4\x01s\x80\x08\x88\xc8\x1aX\xf6\xe9\x9bn

        hex (from openssl)
            79:B4:59:E6:7B:B6:E5:E4:01:73:80:08:88:C8:1A:58:F6:E9:9B:6E

        via this function:
            79B459E67BB6E5E40173800888C81A58F6E99B6E
    """
    # input = "y\xb4Y\xe6{\xb6\xe5\xe4\x01s\x80\x08\x88\xc8\x1aX\xf6\xe9\x9bn"
    _as_hex = binascii.b2a_hex(input)
    # _as_hex = "79b459e67bb6e5e40173800888c81a58f6e99b6e"
    _as_hex = _as_hex.upper()
    # _as_hex = "79B459E67BB6E5E40173800888C81A58F6E99B6E"
    _as_hex_str = _as_hex.decode("utf8")
    return _as_hex_str


def curve_to_nist(curve_name: str) -> str:
    if curve_name in ("secp256r1", "prime256v1"):
        return "P-256"
    elif curve_name == "secp384r1":
        return "P-384"
    elif curve_name == "secp521r1":
        return "P-521"
    raise ValueError("Unknown curve: %s" % curve_name)


def domains_from_list(
    domain_names: Iterable[str],
    allow_hostname: bool = True,
    allow_ipv4: bool = False,
    allow_ipv6: bool = False,
    ipv6_require_compressed: bool = False,
) -> List[str]:
    """
    Turns a list of strings into a standardized list of domain names.

    Will raise `ValueError("invalid domain")` if non-conforming elements are encountered.

    This invokes `validate_domains`, which uses a simple regex to validate each domain in the list.

    :param domain_names: (required) An iterable list of strings
    :param allow_hostname: bool, default True
        added in 1.0.4
    :param allow_ipv4: bool, default False
        added in 1.0.4
    :param allow_ipv6: bool, default False
        added in 1.0.4
    :param ipv6_require_compressed: bool, default False
        added in 1.0.5
    """
    domain_names = [d for d in [d.strip().lower() for d in domain_names] if d]
    # make the list unique
    domain_names = sorted(list(set(domain_names)))
    # validate the list
    validate_domains(
        domain_names,
        allow_hostname=allow_hostname,
        allow_ipv4=allow_ipv4,
        allow_ipv6=allow_ipv6,
        ipv6_require_compressed=ipv6_require_compressed,
    )
    return domain_names


def domains_from_string(
    text: str,
    allow_hostname: bool = True,
    allow_ipv4: bool = False,
    allow_ipv6: bool = False,
    ipv6_require_compressed: bool = False,
) -> List[str]:
    """
    This invokes `domains_from_list` which invokes `validate_domains`, which uses a simple regex to validate each domain in the list.

    This will raise a `ValueError("invalid domain")` on the first invalid domain

    :param text: (required) Turns a comma-separated-list of domain names into a list
    :param allow_hostname: bool, default True
        added in 1.0.4
    :param allow_ipv4: bool, default False
        added in 1.0.4
    :param allow_ipv6: bool, default False
        added in 1.0.4
    :param ipv6_require_compressed: bool, default False
        added in 1.0.5
    """
    # generate list
    domain_names = text.split(",")
    return domains_from_list(
        domain_names,
        allow_hostname=allow_hostname,
        allow_ipv4=allow_ipv4,
        allow_ipv6=allow_ipv6,
        ipv6_require_compressed=ipv6_require_compressed,
    )


def hex_with_colons(as_hex: str) -> str:
    # as_hex = '79B459E67BB6E5E40173800888C81A58F6E99B6E'
    _pairs = [as_hex[idx : idx + 2] for idx in range(0, len(as_hex), 2)]
    # _pairs = ['79', 'B4', '59', 'E6', '7B', 'B6', 'E5', 'E4', '01', '73', '80', '08', '88', 'C8', '1A', '58', 'F6', 'E9', '9B', '6E']
    output = ":".join(_pairs)
    # '79:B4:59:E6:7B:B6:E5:E4:01:73:80:08:88:C8:1A:58:F6:E9:9B:6E'
    return output


def identify_san_type(
    san: str,
) -> Literal["hostname", "ipv4", "ipv6"]:
    """
    This does a rudimentary check against hostnames (default) and optionally
    ipv4 and ipv6.

    see also: validate_domains
    added in 1.0.4
    """
    if RE_cert_domain.match(san):
        if RE_ipv4.match(san):
            return "ipv4"
        return "hostname"
    if RE_ipv4.match(san):
        return "ipv4"
    if RE_ipv6.match(san):
        return "ipv6"
    raise ValueError("invalid san: `%s`" % san)


def jose_b64(b: bytes) -> str:
    # helper function base64 encode for jose spec
    return base64.urlsafe_b64encode(b).decode("utf8").replace("=", "")


def md5_text(text: Union[bytes, str]) -> str:
    if isinstance(text, str):
        text = text.encode()
    return hashlib.md5(text).hexdigest()


def new_pem_tempfile(pem_data: Union[str, bytes]) -> tempfile._TemporaryFileWrapper:
    """
    this is just a convenience wrapper to create a tempfile and seek(0)

    :param pem_data: PEM encoded string to seed the tempfile with
    :type pem_data: str
    :returns: a tempfile instance
    :rtype: tempfile.NamedTemporaryFile
    """
    pem_bytes = pem_data.encode() if isinstance(pem_data, str) else pem_data
    return new_data_tempfile(pem_bytes)


def new_data_tempfile(data_bytes: bytes) -> tempfile._TemporaryFileWrapper:
    """
    this is just a convenience wrapper to create a tempfile and seek(0)

    :param data: string to seed the tempfile with
    :type data: bytes
    :returns: a tempfile instance
    :rtype: tempfile.NamedTemporaryFile
    """
    if not isinstance(data_bytes, bytes):
        raise ValueError("data MUST be bytes")
    tmpfile_data = tempfile.NamedTemporaryFile()
    tmpfile_data.write(data_bytes)
    tmpfile_data.seek(0)
    return tmpfile_data


def new_der_tempfile(der_data: bytes) -> tempfile._TemporaryFileWrapper:
    """
    this is just a convenience wrapper to create a tempfile and seek(0)

    :param der_data: DER encoded string to seed the tempfile with
    :type der_data: str
    :returns: a tempfile instance
    :rtype: `tempfile.NamedTemporaryFile`
    """
    return new_data_tempfile(der_data)


def split_pem_chain(pem_text: str) -> List[str]:
    """
    splits a PEM encoded Certificate chain into multiple Certificates

    :param pem_text: PEM formatted string containing one or more Certificates
    :type pem_text: str
    :returns: a list of PEM encoded Certificates
    :rtype: list
    """
    _certs = CERT_PEM_REGEX.findall(pem_text)
    certs = [cleanup_pem_text(i) for i in _certs]
    return certs


def validate_domains(
    domain_names: Iterable[str],
    allow_hostname: bool = True,
    allow_ipv4: bool = False,
    allow_ipv6: bool = False,
    ipv6_require_compressed: bool = False,
) -> bool:
    """
    Ensures each items of the iterable `domain_names` is qualified for inclusion
    in a x509 certificate.

    This does a rudimentary check against hostnames (default) and optionally
    ipv4 and ipv6.

    see also: identify_san_type

    :param domain_names: (required) An iterable list of strings
    :param allow_hostname: bool, default True
        added in 1.0.4
    :param allow_ipv4: bool, default False
        added in 1.0.4
    :param allow_ipv6: bool, default False
        added in 1.0.4
    :param ipv6_require_compressed: bool, default False
        added in 1.0.5
    """
    for d in domain_names:
        if allow_hostname and RE_cert_domain.match(d):
            if RE_ipv4.match(d):
                if not allow_ipv4:
                    raise ValueError("invalid domain: `%s`" % d)
            continue
        if allow_ipv4 and RE_ipv4.match(d):
            continue
        if allow_ipv6 and RE_ipv6.match(d):
            # require compressed
            if ipv6_require_compressed:
                validate_ipv6_address(d, ipv6_require_compressed=True)
            # TODO: drop out special prefixes
            # https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
            continue
        raise ValueError("invalid domain: `%s`" % d)
    return True


def validate_ipv6_address(
    domain_name: str,
    ipv6_require_compressed: bool = False,
) -> Literal[True]:
    try:
        # _obj = ipaddress.ip_address(domain_name)
        _obj = ipaddress.IPv6Address(domain_name)
        if ipv6_require_compressed:
            if _obj.compressed != domain_name:
                raise ValueError(
                    "invalid domain: `%s`; ipv6 must be compressed." % domain_name
                )
        return True
    except ipaddress.AddressValueError as exc:
        raise ValueError(
            'invalid domain: `%s`; ipaddress.AddressValueError("%s").'
            % (domain_name, exc.args[0])
        )


# ------------------------------------------------------------------------------

'''

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

# DER-encoded OID for id-ml-dsa-44 (2.16.840.1.101.3.4.3.17)
MLDSA44_OID_DER = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11"


def _read_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Read a single ASN.1 DER Tag-Length-Value element."""
    tag = buf[offset]
    offset += 1
    first_len = buf[offset]
    offset += 1

    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        length = int.from_bytes(buf[offset : offset + num_bytes], "big")
        offset += num_bytes

    value = buf[offset : offset + length]
    return tag, value, offset + length


def load_mldsa44_private_key(
    pem_str: str, password: Optional[bytes] = None
) -> MLDSA44PrivateKey:
    """Load an ML-DSA-44 private key from PEM supporting RFC 9881 seed, both, and expanded formats."""
    pem_bytes = pem_str.replace("\\n", "\n").encode("utf-8")

    # 1. Try cryptography's native loader first (handles encrypted PKCS#8 and standard seed format)
    try:
        key = serialization.load_pem_private_key(pem_bytes, password=password)
        if not isinstance(key, MLDSA44PrivateKey):
            raise TypeError(f"Expected MLDSA44PrivateKey, got {type(key).__name__}")
        return key
    except ValueError:
        if password is not None:
            raise  # Encrypted keys must be decrypted before manual DER inspection

    # 2. Strip PEM headers and decode base64 to DER
    lines = [
        line.strip()
        for line in pem_bytes.decode("utf-8").splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    der = base64.b64decode("".join(lines))

    # 3. Parse PKCS#8 OneAsymmetricKey ::= SEQUENCE { version, privateKeyAlgorithm, privateKey, ... }
    outer_tag, pkcs8_body, _ = _read_tlv(der, 0)
    if outer_tag != 0x30:  # SEQUENCE
        raise ValueError("Invalid PKCS#8 structure: expected outer SEQUENCE")

    _, _, offset = _read_tlv(pkcs8_body, 0)  # version (INTEGER)
    alg_tag, alg_body, offset = _read_tlv(
        pkcs8_body, offset
    )  # privateKeyAlgorithm (SEQUENCE)
    if alg_tag != 0x30 or MLDSA44_OID_DER not in alg_body:
        raise ValueError("Key algorithm is not ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17)")

    pk_tag, inner_key_bytes, _ = _read_tlv(
        pkcs8_body, offset
    )  # privateKey (OCTET STRING)
    if pk_tag != 0x04:
        raise ValueError("Invalid PKCS#8 privateKey wrapper: expected OCTET STRING")

    # 4. Inspect the RFC 9881 ML-DSA-44-PrivateKey CHOICE inside privateKey
    choice_tag, choice_val, _ = _read_tlv(inner_key_bytes, 0)

    # Variant A: seed [0] IMPLICIT OCTET STRING (SIZE (32)) -> Tag 0x80
    if choice_tag == 0x80 and len(choice_val) == 32:
        return MLDSA44PrivateKey.from_seed_bytes(choice_val)

    # Variant B: both SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING (2560) } -> Tag 0x30
    if choice_tag == 0x30:
        seed_tag, seed_bytes, _ = _read_tlv(choice_val, 0)
        if seed_tag == 0x04 and len(seed_bytes) == 32:
            return MLDSA44PrivateKey.from_seed_bytes(seed_bytes)

    # Variant C: expandedKey OCTET STRING (SIZE (2560)) -> Tag 0x04
    if choice_tag == 0x04 and len(choice_val) == 2560:
        raise NotImplementedError(
            "PEM contains an expanded-only ML-DSA-44 private key (2,560 bytes) without a 32-byte seed. "
            "Python's cryptography library only supports loading ML-DSA keys from a 32-byte seed."
        )

    raise ValueError(
        f"Unrecognized ML-DSA-44 private key ASN.1 tag: 0x{choice_tag:02x}"
    )
'''
