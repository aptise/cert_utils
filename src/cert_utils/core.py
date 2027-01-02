# stdlib
import base64
import binascii
import datetime
import hashlib
import ipaddress
import logging
import warnings
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple
from typing import TYPE_CHECKING
from typing import Union

# pypi
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import utils as asymmetric_utils
from cryptography.x509 import verification
import josepy
from typing_extensions import Literal

# localapp
from .errors import CertUtilsError
from .errors import CertUtilsError_CsrGeneration
from .errors import CertUtilsError_InvalidCertificate
from .errors import CertUtilsError_InvalidCSR
from .errors import CertUtilsError_InvalidKey
from .errors import CryptographyError
from .model import ALLOWED_BITS_RSA
from .model import ALLOWED_CURVES_ECDSA
from .model import ALLOWED_VARIANTS_MLDSA
from .model import CertificateData
from .model import CSRData
from .model import KeyData
from .model import KeyTechnology
from .model import KeyTechnologyEnum
from .utils import CERT_PEM_REGEX
from .utils import cleanup_pem_text
from .utils import convert_binary_to_hex
from .utils import curve_to_nist
from .utils import jose_b64
from .utils import split_pem_chain
from .utils import SUPPORTED_TECHNOLOGIES
from .utils import TECHNOLOGY_RETURN_VALUES

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import (
        CertificatePublicKeyTypes,
    )
    from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
    from cryptography.hazmat.primitives.hashes import HashAlgorithm
    from cryptography.x509 import Certificate
    from cryptography.x509 import CertificateSigningRequest
    from cryptography.x509.name import Name
    from typing_extensions import Protocol

    class _PublicKeySPKI(Protocol):
        def public_bytes(self, encoding: Any, format: Any) -> bytes: ...


# ------------------------------------------------------------------------------

log = logging.getLogger("cert_utils")
log.setLevel(logging.INFO)

# ------------------------------------------------------------------------------


ACME_VERSION = "v2"


# If True, will:
# * disable SSL Verification
# * disable HTTP Challenge pre-Read
TESTING_ENVIRONMENT = False

# LetsEncrypt max
MAX_DOMAINS_PER_CERTIFICATE = 100


# ==============================================================================


EXTENSION_TO_MIME = {
    "pem": {
        "*": "application/x-pem-file",
    },
    "cer": {
        "*": "application/pkix-cert",
    },
    "crt": {
        "CertificateCA": "application/x-x509-ca-cert",
        "CertificateSigned": "application/x-x509-server-cert",
    },
    "p7c": {
        "*": "application/pkcs7-mime",
    },
    "der": {
        "CertificateCA": "application/x-x509-ca-cert",
        "CertificateSigned": "application/x-x509-server-cert",
    },
    "key": {
        "*": "application/pkcs8",
    },
}


# ==============================================================================


# ==============================================================================


def make_csr(
    domain_names: Optional[List[str]] = None,
    key_pem: Optional[str] = None,
    ipaddrs: Optional[List[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]] = None,
    must_staple: bool = False,
    max_domains: int = MAX_DOMAINS_PER_CERTIFICATE,
) -> str:
    """
    :param domain_names: a list of fully qualified domain names
    :type domain_names: list of strings
    :param key_pem: a PEM encoded PrivateKey
    :type key_pem: str
    :param ipaddrs: a list of ip addresses
    :type ipaddrs: list of strings
    :param bool must_staple: Whether to include the TLS Feature extension (aka
        OCSP Must Staple: https://tools.ietf.org/html/rfc7633).

    :param int max_domains: the max domains to put on a certificate;
        defaults to package max

    :returns: CSR, likely PEM encoded
    :rtype: str
    """
    log.info("make_csr >")
    # General CSR size guard, not an issuer/profile-specific rate limit.

    if domain_names is None:
        domain_names = []
    if ipaddrs is None:
        ipaddrs = []
    if len(domain_names) + len(ipaddrs) == 0:
        raise CertUtilsError_CsrGeneration(
            "At least one of domains or ipaddrs parameter need to be not empty"
        )
    elif len(domain_names) + len(ipaddrs) > max_domains:
        raise CertUtilsError_CsrGeneration(
            "LetsEncrypt can only allow `%s` domains per certificate"
        )

    if not key_pem:
        raise ValueError("Must submit `key_pem`")
    private_key = serialization.load_pem_private_key(key_pem.encode(), password=None)
    if not isinstance(
        private_key,
        (
            dsa.DSAPrivateKey,
            ec.EllipticCurvePrivateKey,
            ed25519.Ed25519PrivateKey,
            ed448.Ed448PrivateKey,
            rsa.RSAPrivateKey,
        ),
    ):
        raise ValueError(f"Invalid private key type: {type(private_key)}")
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(d) for d in domain_names]
                + [x509.IPAddress(i) for i in ipaddrs]
            ),
            critical=False,
        )
    )
    if must_staple:
        builder = builder.add_extension(
            x509.TLSFeature([x509.TLSFeatureType.status_request]),
            critical=False,
        )
    csr = builder.sign(private_key, hashes.SHA256())
    pem_bytes = csr.public_bytes(serialization.Encoding.PEM)
    return pem_bytes.decode()


def parse_cert__domains(
    cert_pem: str,
) -> List[str]:
    """
    gets ALL domains from a Certificate
        * san (subjectAlternateName)
        * subject (commonName)

    :param cert_pem: a PEM encoded Certificate
    :type cert_pem: str
    :returns: List of Fully Qualified Domain Names (str) in the Certificate
    :rtype: list
    """
    log.info("parse_cert__domains >")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    return _cryptography__cert_or_req__all_names(cert)


def parse_csr_domains(
    csr_pem: str,
    submitted_domain_names: Optional[List[str]] = None,
) -> List[str]:
    """
    checks found names against `submitted_domain_names`

    `submitted_domain_names` should be all lowecase

    :param csr_pem: a PEM encoded CSR, required
    :type csr_pem: str
    :param submitted_domain_names: Optional. Default `None``. A list of fully
      qualified domain names, all lowercase. If provided, parity between the
      detected and submitted domains will be checked, and a `ValueError` will be
      raised if the lists are not identical.
    :type submitted_domain_names: list
    :returns: List of Fully Qualified Domain Names (str) in the CSR
    :rtype: list
    """
    log.info("parse_csr_domains >")
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    found_domains = _cryptography__cert_or_req__all_names(csr)

    # ensure our CERT matches our submitted_domain_names
    if submitted_domain_names is not None:
        for domain in found_domains:
            if domain not in submitted_domain_names:
                raise ValueError("domain %s not in submitted_domain_names" % domain)
        for domain in submitted_domain_names:
            if domain not in found_domains:
                raise ValueError("domain %s not in found_domains" % domain)

    return sorted(found_domains)


def validate_key(
    key_pem: str,
) -> Optional[TECHNOLOGY_RETURN_VALUES]:
    """
    raises an Exception if invalid
    returns the key_technology if valid

    :param key_pem: a PEM encoded PrivateKey
    :type key_pem: str
    :returns: If the key is valid, it will return a Tuple wherein
        - The first element is the Key's technology (EC, RSA)
        - The second element is a Tuple with the key's type.
            (RSA, (bits, ))
            (EC, (curve_name, ))

      If the key is not valid, an exception will be raised.
    :rtype: str

    CHANGED
        prior to v1.0.0, this only returned the key's technology (EC, RSA)
    """
    log.info("validate_key >")
    try:
        key = serialization.load_pem_private_key(key_pem.encode(), None)
        if isinstance(key, rsa.RSAPrivateKey):
            return ("RSA", (key.key_size,))
        elif isinstance(key, ec.EllipticCurvePrivateKey):
            curve_name = curve_to_nist(key.curve.name)
            return ("EC", (curve_name,))
        elif isinstance(key, mldsa.MLDSA44PrivateKey):
            return ("ML-DSA", (44,))
        return None
    except Exception as exc:
        raise CertUtilsError_InvalidKey(exc)


def validate_csr(
    csr_pem: str,
) -> bool:
    """
    raises an error if invalid

    :param csr_pem: a PEM encoded CSR, required
    :type csr_pem: str
    :returns: True
    :rtype: bool
    """
    log.info("validate_csr >")
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    if not csr.is_signature_valid:
        raise CertUtilsError_InvalidCSR("invalid CSR signature")
    return True


def validate_cert(
    cert_pem: str,
) -> bool:
    """
    raises an error if invalid

    :param cert_pem: a PEM encoded Certificate
    :type cert_pem: str
    :returns: True
    :rtype: bool
    """
    log.info("validate_cert >")
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
    except Exception as exc:
        raise CertUtilsError_InvalidCertificate(exc)
    if not cert:
        raise CertUtilsError_InvalidCertificate()
    return True


def fingerprint_cert(
    cert_pem: str,
    algorithm: str = "sha1",
) -> str:
    """
    Derives the Certificate's fingerprint

    colons will be removed, they can be reintroduced on render

    :param cert_pem: a PEM encoded Certificate
    :type cert_pem: str
    :param algorithm: default "sha1"
    :type algorithm: str
    :returns: Raw fingerprint data (e.g. without notation to separate pairs with colons)
    :rtype: str
    """
    log.info("fingerprint_cert >")
    _accepted_algorithms = ("sha1", "sha256", "md5")
    if algorithm not in _accepted_algorithms:
        raise ValueError(
            "algorithm `%s` not in `%s`" % (algorithm, _accepted_algorithms)
        )
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
    except Exception as exc:
        raise CertUtilsError_InvalidCertificate(exc)
    if not cert:
        raise CertUtilsError_InvalidCertificate()
    _hash: "HashAlgorithm"
    if algorithm == "sha1":
        _hash = hashes.SHA1()
    elif algorithm == "sha256":
        _hash = hashes.SHA256()
    elif algorithm == "md5":
        _hash = hashes.MD5()
    _fingerprint_bytes = cert.fingerprint(_hash)
    fingerprint = _fingerprint_bytes.hex().upper()
    return fingerprint


def modulus_md5_key(
    key_pem: str,
) -> Optional[str]:
    """
    Deprecated: use parse_key__spki_sha256 for RSA and EC key relationships.
    SPKI digests are different identifiers; do not compare them to modulus MD5.

    :param key_pem: a PEM encoded PrivateKey
    :type key_pem: str
    :returns: md5 digest of key's modulus
    :rtype: str or None
    """
    # ???: Should this raise an Exception instead of returning `None`?
    warnings.warn(
        "modulus_md5_key is deprecated; use parse_key__spki_sha256 "
        "for RSA and EC key relationships (digest values differ).",
        DeprecationWarning,
        stacklevel=2,
    )
    log.info("modulus_md5_key >")
    privkey = serialization.load_pem_private_key(key_pem.encode(), password=None)
    if isinstance(privkey, rsa.RSAPrivateKey):
        modn = privkey.public_key().public_numbers().n  # type: ignore[union-attr]
        data_str = "{:X}".format(modn)
    else:
        return None
    data_bytes = data_str.encode()
    data_str = hashlib.md5(data_bytes).hexdigest()
    return data_str


def modulus_md5_csr(
    csr_pem: str,
) -> Optional[str]:
    """
    Deprecated: use parse_csr__spki_sha256 for RSA and EC key relationships.
    SPKI digests are different identifiers; do not compare them to modulus MD5.

    :param csr_pem: a PEM encoded CSR
    :type csr_pem: str
    :returns: md5 digest of CSR's modulus
    :rtype: str or None
    """
    # TODO: Support EC Key Modulus Variant - https://github.com/aptise/cert_utils/issues/15
    # ???: Should this raise an Exception instead of returning `None`?
    warnings.warn(
        "modulus_md5_csr is deprecated; use parse_csr__spki_sha256 "
        "for RSA and EC key relationships (digest values differ).",
        DeprecationWarning,
        stacklevel=2,
    )
    log.info("modulus_md5_csr >")
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    _pubkey = csr.public_key()
    _keytype = _cryptography__public_key_technology(_pubkey)
    assert _keytype
    _keytype_basic = _keytype[0]
    if _keytype_basic == "RSA":
        modn = _pubkey.public_numbers().n  # type: ignore[union-attr]
        data_str = "{:X}".format(modn)
    elif _keytype_basic == "EC":
        return None
    elif _keytype_basic == "ML-DSA":
        return None
    else:
        return None
    data_bytes = data_str.encode()
    data_str = hashlib.md5(data_bytes).hexdigest()
    return data_str


def modulus_md5_cert(
    cert_pem: str,
) -> Optional[str]:
    """
    Deprecated: use parse_cert__spki_sha256 for RSA and EC key relationships.
    SPKI digests are different identifiers; do not compare them to modulus MD5.

    :param cert_pem: a PEM encoded Certificate
    :type cert_pem: str
    :returns: md5 digest of Certificate's modulus
    :rtype: str or None
    """
    warnings.warn(
        "modulus_md5_cert is deprecated; use parse_cert__spki_sha256 "
        "for RSA and EC key relationships (digest values differ).",
        DeprecationWarning,
        stacklevel=2,
    )
    log.info("modulus_md5_cert >")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    _pubkey = cert.public_key()
    _keytype = _cryptography__public_key_technology(_pubkey)
    assert _keytype
    _keytype_basic = _keytype[0]
    if _keytype_basic == "RSA":
        modn = _pubkey.public_numbers().n  # type: ignore[union-attr]
        data_str = "{:X}".format(modn)
    else:
        # EC/ML-DSA
        return None
    data_bytes = data_str.encode()
    data_str = hashlib.md5(data_bytes).hexdigest()
    return data_str


def parse_cert__enddate(
    cert_pem: str,
) -> "datetime.datetime":
    """
    :param cert_pem: PEM encoded Certificate
    :type cert_pem: str
    :returns: end date
    :rtype: datetime.datetime
    """
    log.info("parse_cert__enddate >")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    date = cert.not_valid_after_utc
    # date = date.replace(tzinfo=None)
    return date


def parse_cert__startdate(
    cert_pem: str,
) -> "datetime.datetime":
    """
    :param cert_pem: PEM encoded Certificate
    :type cert_pem: str
    :returns: start date
    :rtype: datetime.datetime
    """
    log.info("parse_cert__startdate >")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    date = cert.not_valid_before_utc
    # date = date.replace(tzinfo=None)
    return date


def parse_cert__spki_sha256(
    cert_pem: str,
    cryptography_cert: Optional["Certificate"] = None,
    key_technology_basic: Optional[str] = None,
    as_b64: Optional[bool] = None,
) -> str:
    """
    :param str cert_pem: PEM encoded Certificate
    :param cryptography_cert: optional hint to aid in crypto commands
    :type cryptography_cert: cryptography.x509.Certificate
    :param str key_technology_basic: legacy compatibility argument
    :param bool as_b64: encode with b64?
    :returns: spki sha256
    :rtype: str
    """
    log.info("parse_cert__spki_sha256 >")
    if not cryptography_cert:
        cryptography_cert = x509.load_pem_x509_certificate(cert_pem.encode())
    assert cryptography_cert is not None  # nest under `if TYPE_CHECKING` not needed
    cryptography_publickey = cryptography_cert.public_key()
    return _cryptography__public_key_spki_sha256(
        cryptography_publickey,
        as_b64=as_b64,
    )


def parse_cert__key_technology(
    cert_pem: str,
) -> Optional[TECHNOLOGY_RETURN_VALUES]:
    """
    :param cert_pem: PEM encoded Certificate
    :type cert_pem: str
    :returns: key technology type
    :rtype: TECHNOLOGY_RETURN_VALUES
    """
    log.info("parse_cert__key_technology >")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    publickey = cert.public_key()
    return _cryptography__public_key_technology(publickey)


def _new_certificate_data(
    issuer: str,
    subject: str,
    startdate: datetime.datetime,
    enddate: datetime.datetime,
    fingerprint_sha1: str,
) -> CertificateData:
    """Build the complete metadata shape after required fields are parsed."""
    return {
        "issuer": issuer,
        "subject": subject,
        "enddate": enddate,
        "startdate": startdate,
        "SubjectAlternativeName": None,
        "key_technology": None,
        "fingerprint_sha1": fingerprint_sha1,
        "spki_sha256": None,
        "issuer_uri": None,
        "authority_key_identifier": None,
        "serial": None,
    }


def parse_cert(
    cert_pem: str,
) -> CertificateData:
    """
    :param cert_pem: PEM encoded Certificate
    :type cert_pem: str
    :returns: dict representation of select Certificate information
    :rtype: dict
    """
    log.info("parse_cert >")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    publickey = cert.public_key()
    rval = _new_certificate_data(
        issuer=_format_cryptography_components(cert.issuer),
        subject=_format_cryptography_components(cert.subject),
        startdate=cert.not_valid_before_utc,
        enddate=cert.not_valid_after_utc,
        fingerprint_sha1=cert.fingerprint(hashes.SHA1()).hex().upper(),
    )
    rval["key_technology"] = _cryptography__public_key_technology(publickey)
    rval["spki_sha256"] = parse_cert__spki_sha256(
        cert_pem=cert_pem,
        cryptography_cert=cert,
        as_b64=False,
    )
    rval["serial"] = cert.serial_number
    try:
        ext = cert.extensions.get_extension_for_oid(
            x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        if ext:
            _names: List[str] = ext.value.get_values_for_type(x509.DNSName)  # type: ignore[attr-defined]
            rval["SubjectAlternativeName"] = sorted(_names)
    except x509.ExtensionNotFound as exc:  # noqa: F841
        pass
    try:
        authority_key = cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        )
    except x509.ExtensionNotFound:
        pass
    else:
        key_identifier = authority_key.value.key_identifier
        if key_identifier is not None:
            rval["authority_key_identifier"] = convert_binary_to_hex(key_identifier)
    try:
        ext = cert.extensions.get_extension_for_oid(
            x509.oid.ExtensionOID.AUTHORITY_INFORMATION_ACCESS
        )
        if ext:
            for _item in ext.value:  # type: ignore[attr-defined]
                if not isinstance(
                    _item,
                    x509.extensions.AccessDescription,
                ):
                    continue
                # _item.access_method is either:
                # * cryptography.x509.oid.AuthorityInformationAccessOID.OCSP
                # * cryptography.x509.oid.AuthorityInformationAccessOID.CA_ISSUERS
                # we only care about CA_ISSUERS
                if (
                    _item.access_method
                    == x509.oid.AuthorityInformationAccessOID.CA_ISSUERS
                ):
                    if isinstance(
                        _item.access_location,
                        x509.UniformResourceIdentifier,
                    ):
                        rval["issuer_uri"] = _item.access_location.value
    except x509.ExtensionNotFound as exc:  # noqa: F841
        pass
    return rval


def parse_csr__key_technology(
    csr_pem: str,
    csr: Optional["CertificateSigningRequest"] = None,
) -> Optional[TECHNOLOGY_RETURN_VALUES]:
    """
    :param csr_pem: PEM encoded CSR
    :type csr_pem: str
    :param _csr: cryptography CSR object
    :type csr: `cryptography.x509.CertificateSigningRequest`
    :returns: key technology type
    :rtype: str or None
    """
    log.info("parse_csr__key_technology >")
    if not csr:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    assert csr is not None  # nest under `if TYPE_CHECKING` not needed
    csr_pubkey = csr.public_key()
    return _cryptography__public_key_technology(csr_pubkey)


def parse_csr__spki_sha256(
    csr_pem: str,
    csr: Optional["CertificateSigningRequest"] = None,
    key_technology_basic: Optional[str] = None,
    as_b64: Optional[bool] = None,
) -> str:
    """
    :param str csr_pem: CSR in PEM encoding
    :param object csr: optional hint to aid in crypto commands
    :param str key_technology_basic: legacy compatibility argument
    :param bool as_b64: encode with b64?
    :returns: spki sha256
    :rtype: str
    """
    log.info("parse_csr__spki_sha256 >")
    if not csr:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    assert csr is not None  # nest under `if TYPE_CHECKING` not needed
    publickey = csr.public_key()
    spki_sha256 = _cryptography__public_key_spki_sha256(publickey, as_b64=as_b64)
    return spki_sha256


def parse_csr(
    csr_pem: str,
) -> CSRData:
    """
    :param str csr_pem: CSR in PEM encoding
    :returns: dict of select CSR data
    :rtype: dict
    """
    log.info("parse_csr >")
    rval: CSRData = {
        "key_technology": None,
        "spki_sha256": None,
        "SubjectAlternativeName": [],
        "subject": None,
    }

    csr = x509.load_pem_x509_csr(csr_pem.encode())
    # _subject = csr.subject.get_attributes_for_oid(cryptography.x509.oid.NameOID.COMMON_NAME)
    # _subject[0].value
    rval["subject"] = csr.subject.rfc4514_string() if csr.subject else ""
    try:
        ext = csr.extensions.get_extension_for_oid(
            x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        if ext:
            _names = ext.value.get_values_for_type(x509.DNSName)  # type: ignore[attr-defined]
            rval["SubjectAlternativeName"] = sorted(_names)
    except Exception as exc:  # noqa: F841
        pass
    rval["key_technology"] = _cryptography__public_key_technology(csr.public_key())
    rval["spki_sha256"] = parse_csr__spki_sha256(
        csr_pem=csr_pem,
        csr=csr,
        as_b64=False,
    )
    return rval


def parse_key__spki_sha256(
    key_pem: str,
    publickey: Optional["_PublicKeySPKI"] = None,
    key_technology_basic: Optional[str] = None,
    as_b64: Optional[bool] = None,
) -> str:
    """
    :param str key_pem: Key in PEM form
    :param publickey: An already loaded public key, if available.
    :param str key_technology_basic: legacy compatibility argument
    :param bool as_b64: encode with b64?
    :returns: spki sha256
    :rtype: str
    """
    log.info("parse_key__spki_sha256 >")
    if not publickey:
        privkey = serialization.load_pem_private_key(key_pem.encode(), password=None)
        publickey = privkey.public_key()  # type: ignore[union-attr]
    assert publickey is not None  # nest under `if TYPE_CHECKING` not needed
    spki_sha256 = _cryptography__public_key_spki_sha256(publickey, as_b64=as_b64)
    return spki_sha256


def parse_key__technology_basic(
    key_pem: str,
    privatekey: Optional["PrivateKeyTypes"] = None,
) -> SUPPORTED_TECHNOLOGIES:
    """
    :param str key_pem: Key in PEM form
    :param object privatekey: optional private key
    :returns: key technology
    :rtype: str
    """
    log.info("parse_key__technology_basic >")
    if not privatekey:
        privatekey = serialization.load_pem_private_key(key_pem.encode(), None)
    assert privatekey is not None  # nest under `if TYPE_CHECKING` not needed
    if isinstance(privatekey, ec.EllipticCurvePrivateKey):
        # curve_name = curve_to_nist(privatekey.curve.name)
        # return ("EC", (curve_name,))
        return "EC"
    elif isinstance(
        privatekey,
        (
            mldsa.MLDSA44PrivateKey,
            mldsa.MLDSA65PrivateKey,
            mldsa.MLDSA87PrivateKey,
        ),
    ):
        return "ML-DSA"
    elif isinstance(privatekey, rsa.RSAPrivateKey):
        # return ("RSA", (privatekey.key_size,))
        return "RSA"
    raise CertUtilsError_InvalidKey("I don't know what kind of key this is")


def parse_key(
    key_pem: str,
) -> KeyData:
    """
    !!!: This is a debugging display function. The output is not guaranteed across installations.

    The legacy ``modulus_md5`` output field is deprecated and RSA-only.
    Use ``spki_sha256`` for relationships across RSA and EC keys; its values
    are not interchangeable with modulus MD5 digests. The legacy field is
    retained for compatibility.

    :param str key_pem: Key in PEM encoding
    :returns: dict of select CSR data
    :rtype: dict
    """
    log.info("parse_key >")
    rval: KeyData = {
        "key_technology": None,
        "text": None,
        "modulus_md5": None,
        "key_technology_basic": None,
        "spki_sha256": None,
    }
    try:
        rval["key_technology"] = validate_key(key_pem=key_pem)
    except Exception as exc:
        rval["key_technology"] = str(exc)
    privkey = serialization.load_pem_private_key(key_pem.encode(), password=None)
    publickey = privkey.public_key()  # type: ignore[union-attr]
    if isinstance(privkey, rsa.RSAPrivateKey):
        rval["key_technology_basic"] = "RSA"
        try:
            modn = publickey.public_numbers().n  # type: ignore[union-attr]
            modn = "{:X}".format(modn)
            modn = modn.encode()
            rval["modulus_md5"] = hashlib.md5(modn).hexdigest()
        except Exception as exc:
            rval["XX-modulus_md5"] = str(exc)
    elif isinstance(privkey, ec.EllipticCurvePrivateKey):
        rval["key_technology_basic"] = "EC"
        # EC key relationships use spki_sha256; EC keys have no RSA modulus.
    elif isinstance(
        privkey,
        (
            mldsa.MLDSA44PrivateKey,
            mldsa.MLDSA65PrivateKey,
            mldsa.MLDSA87PrivateKey,
        ),
    ):
        rval["key_technology_basic"] = "ML-DSA"
    rval["spki_sha256"] = parse_key__spki_sha256(
        key_pem="",
        publickey=publickey,
        as_b64=False,
    )
    return rval


def new_account_key(
    key_technology_id: Union[
        Literal[KeyTechnologyEnum.RSA, KeyTechnologyEnum.EC, KeyTechnologyEnum.ML_DSA],
        Literal[
            1,
            2,
            3,
        ],
    ] = KeyTechnologyEnum.RSA,
    rsa_bits: Optional[Literal[2048, 3072, 4096]] = 3072,
    ec_curve: Optional[Literal["P-256", "P-384", "P-521"]] = "P-384",
    ml_dsa_variant: Optional[Literal[44, 65, 87]] = 44,
) -> str:
    """
    :param int key_technology_id: Key Technology type. Default: KeyTechnology.RSA
    :param int rsa_bits: number of bits. default 3072
    :param str ec_curve: default "P-384"
    :param str ml_dsa_variant: default 44
    :returns: AccountKey in PEM format
    :rtype: str
    """
    if key_technology_id in (KeyTechnologyEnum.RSA, KeyTechnology.RSA):
        if rsa_bits not in ALLOWED_BITS_RSA:
            raise ValueError(
                f"cert_utils only supports RSA with bits: `{ALLOWED_BITS_RSA}`; invalid bits: `{rsa_bits}`."
            )

        return new_key_rsa(bits=rsa_bits)
    elif key_technology_id in (KeyTechnologyEnum.EC, KeyTechnology.EC):
        if ec_curve not in ALLOWED_CURVES_ECDSA:
            raise ValueError(
                f"cert_utils only supports EC with curves: `{ALLOWED_CURVES_ECDSA}`; invalid curve: `{ec_curve}`."
            )
        return new_key_ec(curve=ec_curve)
    elif key_technology_id in (KeyTechnologyEnum.ML_DSA, KeyTechnology.ML_DSA):
        if ml_dsa_variant not in ALLOWED_VARIANTS_MLDSA:
            raise ValueError(
                f"cert_utils only supports ML_DSA with variants: `{ALLOWED_VARIANTS_MLDSA}`; invalid variant: `{ml_dsa_variant}`."
            )
        return new_key_mldsa(variant=ml_dsa_variant)
    else:
        raise ValueError("invalid `key_technology_id`")


def new_private_key(
    key_technology_id: Union[
        Literal[KeyTechnologyEnum.RSA, KeyTechnologyEnum.EC, KeyTechnologyEnum.ML_DSA],
        Literal[1, 2, 3],
    ],
    rsa_bits: Optional[Union[Literal[2048], Literal[3072], Literal[4096]]] = 3072,
    ec_curve: Optional[
        Union[Literal["P-256"], Literal["P-384"], Literal["P-521"]]
    ] = "P-384",
    ml_dsa_variant: Optional[Literal[44, 65, 87]] = 44,
) -> str:
    """
    :param key_technology_id: Required key technology (enum or legacy integer).
    :param int rsa_bits: number of bits. default 3072
    :param str ec_curve: ec curve. default P-384
    :param str ml_dsa_variant: default 44
    :returns: PrivateKey in PEM format
    :rtype: str
    """
    if key_technology_id in (KeyTechnologyEnum.RSA, KeyTechnology.RSA):
        kwargs_rsa = {"bits": rsa_bits} if rsa_bits else {}
        return new_key_rsa(**kwargs_rsa)
    elif key_technology_id in (KeyTechnologyEnum.EC, KeyTechnology.EC):
        kwargs_ec = {"curve": ec_curve} if ec_curve else {}
        return new_key_ec(**kwargs_ec)
    elif key_technology_id in (KeyTechnologyEnum.ML_DSA, KeyTechnology.ML_DSA):
        kwargs_mldsa = {"variant": ml_dsa_variant} if ml_dsa_variant else {}
        return new_key_mldsa(**kwargs_mldsa)
    else:
        raise ValueError("invalid `key_technology_id`")


def new_key_ec(
    curve: Union[Literal["P-256"], Literal["P-384"], Literal["P-521"]] = "P-384",
) -> str:
    """
    :param str curve: Which EC curve to use
    :returns: ECDSA Key in PEM format
    :rtype: str
    """
    log.info("new_key_ec >")
    log.debug(".new_key_ec > curve = %s", curve)
    if curve not in ALLOWED_CURVES_ECDSA:
        raise ValueError(
            f"cert_utils only supports EC with curves: `{ALLOWED_CURVES_ECDSA}`; invalid curve: `{curve}`."
        )

    if curve == "P-256":
        key = ec.generate_private_key(ec.SECP256R1())
    elif curve == "P-384":
        key = ec.generate_private_key(ec.SECP384R1())
    elif curve == "P-521":
        key = ec.generate_private_key(ec.SECP521R1())
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_pem_str = key_pem.decode("utf8")
    key_pem_str = cleanup_pem_text(key_pem_str)
    return key_pem_str


def new_key_mldsa(
    variant: Optional[Literal[44, 65, 87]] = 44,
) -> str:
    """
    :param int variant: ML_DSA variant; default 44
    :returns: ML-DSA Key in PEM format
    :rtype: str
    """
    log.info("new_key_mldsa >")

    if variant not in (44, 65, 87):
        raise ValueError(
            f"cert_utils only supports ML_DSA with variants: `{ALLOWED_VARIANTS_MLDSA}`; invalid variant: `{variant}`."
        )

    key: Union[
        mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey
    ]
    if variant == 44:
        key = mldsa.MLDSA44PrivateKey.generate()
    elif variant == 65:
        key = mldsa.MLDSA65PrivateKey.generate()
    elif variant == 87:
        key = mldsa.MLDSA87PrivateKey.generate()
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_pem_str = key_pem.decode("utf8")
    key_pem_str = cleanup_pem_text(key_pem_str)
    return key_pem_str


def new_key_rsa(
    bits: Union[Literal[2048], Literal[3072], Literal[4096]] = 4096,
) -> str:
    """
    :param int bits: number of bits. default 4096
    :returns: RSA Key in PEM format
    :rtype: str
    """
    log.info("new_key_rsa >")
    log.debug(".new_key_rsa > bits = %s", bits)
    if bits not in ALLOWED_BITS_RSA:
        raise ValueError(
            f"cert_utils only supports RSA with bits: `{ALLOWED_BITS_RSA}`; invalid bits: `{bits}`."
        )
    key_rsa = rsa.generate_private_key(
        public_exponent=65537,
        key_size=bits,
    )
    key_pem = key_rsa.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_pem_str = key_pem.decode("utf8")
    key_pem_str = cleanup_pem_text(key_pem_str)
    return key_pem_str


def cert_and_chain_from_fullchain(
    fullchain_pem: str,
) -> Tuple[str, str]:
    """
    Split `fullchain_pem` into `cert_pem` and `chain_pem`

    :param str fullchain_pem: concatenated Certificate + Chain
    :returns: tuple of two PEM encoded Certificates in the format of
        (LeafCertificate, ChainedIntermediates)
    :rtype: tuple

    Portions of this are a reimplentation of certbot's code
    Certbot's code is Apache2 licensed
    https://raw.githubusercontent.com/certbot/certbot/master/LICENSE.txt
    """
    log.info("cert_and_chain_from_fullchain >")
    return cryptography__cert_and_chain_from_fullchain(fullchain_pem)


def decompose_chain(fullchain_pem: str) -> List[str]:
    """
    Split `fullchain_pem` into multiple PEM encoded certs

    :param str fullchain_pem: concatenated Certificate + Chain
    :returns: list of all PEM Encoded Certificates discovered in the fullchain
    :rtype: list
    """
    log.info("decompose_chain >")
    # First pass: find the boundary of each certificate in the chain.
    # TODO: This will silently skip over any "explanatory text" in between boundaries,
    # which is prohibited by RFC8555.
    certs = split_pem_chain(fullchain_pem)
    if len(certs) < 2:
        raise CertUtilsError(
            "failed to parse fullchain into cert and chain: "
            + "less than 2 certificates in chain"
        )
    # Second pass: for each certificate found, load and re-encode it,
    # with the effect of normalizing any encoding variations (e.g. CRLF, whitespace).
    certs_normalized = []
    for cert_pem in certs:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        certs_normalized.append(cert_pem)
    return certs_normalized


def ensure_chain(
    root_pem: str,
    fullchain_pem: Optional[str] = None,
    cert_pem: Optional[str] = None,
    chain_pem: Optional[str] = None,
    root_pems_other: Optional[List[str]] = None,
    *,
    validation_time: Optional[datetime.datetime] = None,
    purpose: Literal["sslserver", "sslclient"] = "sslserver",
    server_hostname: Optional[str] = None,
) -> bool:
    """
    validates from a root down to a chain
    if chain is a fullchain (with endentity), cert_pem can be None

    THIS WILL RAISE ERRORS, NOT RETURN VALUES

    submit EITHER fullchain_pem or chain_pem+cert_pem

    :param root_pem: The PEM Encoded Root Certificate. Required.
    :type root_pem: str
    :param fullchain_pem: A full Certificate chain in PEM encoding, which
        consists of a Leaf Certificate, and optionally multiple upstream certs in
        a single string.
        If provided:
            * `:param:cert_pem` MUST NOT be provided
            * `:param:chain_pem` MUST NOT be provided.
    :type fullchain_pem: str
    :param cert_pem: the EndEntity or Leaf Certificate.
        If provided:
            * `:param:chain_pem` MUST be provided
            * `:param:fullchain_pem` MUST NOT be provided.
    :type cert_pem: str
    :param chain_pem: A Certificate chain in PEM format, which is multiple
        upstream certs in a single string.
        If provided:
            * `:param:cert_pem` MUST be provided
            * `:param:fullchain_pem` MUST NOT be provided.
    :param root_pems_other: an iterable list of trusted roots certificates, in
       PEM encoding; currently unused.
    Chain verification checks server certificate purpose by default. Pass
    purpose="sslclient" for client certificates. server_hostname optionally
    verifies a particular DNS identity; otherwise the certificate identity is used. For historical validation,
    pass an explicit timezone-aware validation_time; defaults use the current time.

    :returns: True
    :rtype: bool

    """
    log.info("ensure_chain >")
    if purpose not in ("sslserver", "sslclient"):
        raise ValueError("invalid certificate purpose")
    if validation_time is not None and validation_time.utcoffset() is None:
        raise ValueError("validation_time must be timezone-aware")
    if fullchain_pem:
        if chain_pem or cert_pem:
            raise ValueError(
                "If `ensure_chain` is invoked with `fullchain_pem`, do not pass in `chain_pem` or `cert_pem`."
            )
    else:
        if not chain_pem or not cert_pem:
            raise ValueError(
                "If `ensure_chain` is not invoked with `fullchain_pem`, you must pass in `chain_pem` and `cert_pem`."
            )

    if fullchain_pem:
        intermediates = split_pem_chain(fullchain_pem)
        cert_pem = intermediates.pop(0)
    else:
        assert cert_pem
        assert chain_pem
        intermediates = split_pem_chain(chain_pem)
        cert_pem = cert_pem.strip()  # needed to match regex results in above situation

    # sometimes people submit things they should not
    if intermediates and intermediates[-1] == cert_pem:
        intermediates = intermediates[:-1]

    # build a root storage
    root_cert = x509.load_pem_x509_certificate(root_pem.encode())
    store = verification.Store(
        certs=[
            root_cert,
        ]
    )
    intermediate_certs = []
    for _intermediate_pem in reversed(intermediates):
        _intermediate_cert = x509.load_pem_x509_certificate(_intermediate_pem.encode())
        intermediate_certs.append(_intermediate_cert)
    cert_cert = x509.load_pem_x509_certificate(cert_pem.encode())
    builder = verification.PolicyBuilder().store(store)
    if validation_time is not None:
        builder = builder.time(validation_time)
    try:
        if purpose == "sslclient":
            builder.build_client_verifier().verify(cert_cert, intermediate_certs)
        else:
            names = _cryptography__cert_or_req__all_names(cert_cert)
            hostname = server_hostname or (names[0] if names else None)
            if hostname is None:
                raise ValueError("server certificate requires a DNS identity")
            verifier = builder.build_server_verifier(x509.DNSName(hostname))
            verifier.verify(cert_cert, intermediate_certs)
    except Exception as exc:  # noqa: F841
        raise
    return True


def ensure_chain_order(
    chain_certs: List[str],
    cert_pem: Optional[str] = None,
) -> bool:
    """
    :param chain_certs: A list of PEM encoded Certificates. Required.
    :type chain_certs: list
    :param cert_pem: A PEM Encoded Certificate to test against the `chain_certs`.
        Optional
    :type cert_pem: str
    :returns: bool
    :rtype: bool

    Check issuer and subject adjacency in the supplied order.
    Use ensure_chain for trust, signature, purpose and expiry validation.
    """
    log.debug("ensure_chain_order >")
    if cert_pem:
        chain_certs = chain_certs + [cert_pem]
    if len(chain_certs) < 2:
        raise ValueError("must submit 2 or more chain certificates")
    # reverse the cert list
    # we're going to pretend the last item is a root
    r_chain_certs = chain_certs[::-1]
    # stash our data in here
    parsed_certs = {}
    # loop the certs
    for idx, cert_pem in enumerate(r_chain_certs):
        # everyone generates data
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        parsed_certs[idx] = cert
        if idx == 0:
            continue
        # only after the first cert do we need to check the last cert
        upchain = parsed_certs[idx - 1]
        if upchain.subject != cert.issuer:
            raise CertUtilsError("could not verify: upchain does not match issuer")
    return True


def account_key__parse(
    key_pem: str,
) -> Tuple[Dict[str, str], str, str]:
    """
    :param key_pem: (required) the Account Key in PEM format
    :returns: jwk, thumbprint, alg
    :rtype: list

    AccountKey can be: RSA, EC, ML-DSA

    This includes code from acme-tiny [https://github.com/diafygi/acme-tiny]
    acme-tiny is released under the MIT license and Copyright (c) 2015 Daniel Roesler
    """
    log.info("account_key__parse >")

    hash_function: Callable

    # josepy's `thumbprint` defaults to SHA256
    # that works for RSA, but EC needs to scale up
    _key_technology_basic = parse_key__technology_basic(key_pem=key_pem)
    if _key_technology_basic == "RSA":
        alg = "RS256"
    elif _key_technology_basic == "EC":
        alg = "*TBD*"
        # ES256 = P-256 + SHA-256
        # ES384 = P-384 and SHA-384
        # ES512 = P-521 and SHA-512  # 21/12 not a typo
    elif _key_technology_basic == "ML-DSA":
        alg = "*TBD*"
    else:
        raise ValueError("invalid key_technology")

    hash_function = hashes.SHA256
    if _key_technology_basic == "RSA":
        _jwk = josepy.JWKRSA.load(key_pem.encode("utf8"))
        jwk = _jwk.public_key().fields_to_partial_json()
        jwk["kty"] = "RSA"
        hash_function = hashes.SHA256
    elif _key_technology_basic == "ML-DSA":
        from .compat import josepy as compat_josepy

        _jwk = compat_josepy.JWKMLDSA44.load(key_pem.encode("utf8"))
        jwk = _jwk.public_key().fields_to_partial_json()
        jwk["kty"] = "AKP"
        jwk["alg"] = "ML-DSA-44"
        alg = "ML-DSA-44"
    elif _key_technology_basic == "EC":
        _jwk = josepy.JWKEC.load(key_pem.encode("utf8"))
        jwk = _jwk.public_key().fields_to_partial_json()
        jwk["kty"] = "EC"
        """
        jwk will be something like:
            {'crv': 'P-256',
             'x': '...',
             'y': '...'}
        """
        if jwk["crv"] == "P-256":
            alg = "ES256"
            hash_function = hashes.SHA256
        elif jwk["crv"] == "P-384":
            alg = "ES384"
            hash_function = hashes.SHA384
        elif jwk["crv"] == "P-521":
            alg = "ES512"
            hash_function = hashes.SHA512
        else:
            raise ValueError("unknown curve")
    else:
        raise ValueError("x")
    # josepy's `thumbprint` defaults to SHA256
    thumbprint = jose_b64(_jwk.thumbprint(hash_function=hash_function))
    return jwk, thumbprint, alg


def account_key__sign(
    data: Union[str, bytes],
    key_pem: str,
    standardize_signature: Optional[bool] = True,
) -> bytes:
    """
    :param key_pem: (required) the RSA Key in PEM format
    :standardize_signature: For EC, True returns fixed-width r||s; False/None
        returns ASN.1 DER. RSA is unaffected. RSA uses SHA-256.
    :returns: signature
    :rtype: bytes
    """
    log.info("account_key__sign >")
    if not isinstance(data, bytes):
        data = data.encode()
    hash_function: Optional[Callable]
    pkey = serialization.load_pem_private_key(key_pem.encode(), None)
    hash_function = pkey_to_crypto_hash_function(pkey)
    if isinstance(pkey, ec.EllipticCurvePrivateKey):
        if TYPE_CHECKING:
            assert hash_function is not None
        signature = pkey.sign(  # type: ignore[union-attr, call-arg]
            data,
            ec.ECDSA(hash_function()),
        )
        if standardize_signature:
            # https://community.letsencrypt.org/t/debugging-pebble-ec-account-keys/231109/3
            dr, ds = asymmetric_utils.decode_dss_signature(signature)
            length = josepy.jwk.JWKEC.expected_length_for_curve(pkey.curve)
            signature = dr.to_bytes(length=length, byteorder="big") + ds.to_bytes(
                length=length, byteorder="big"
            )
    elif isinstance(pkey, rsa.RSAPrivateKey):
        if TYPE_CHECKING:
            assert hash_function is not None
        signature = pkey.sign(  # type: ignore[union-attr, call-arg]
            data,
            padding.PKCS1v15(),  # type: ignore[arg-type]
            hash_function(),
        )
    elif isinstance(
        pkey,
        (
            mldsa.MLDSA44PrivateKey,
            mldsa.MLDSA65PrivateKey,
            mldsa.MLDSA87PrivateKey,
        ),
    ):
        signature = pkey.sign(  # type: ignore[union-attr, call-arg]
            data,
        )
    else:
        raise ValueError("unsupported private key type")
    return signature


def account_key__verify(
    signature: Union[str, bytes],
    data: Union[str, bytes],
    key_pem: str,
    standardize_signature: Optional[bool] = True,
) -> None:
    """
    :param key_pem: (required) the RSA Key in PEM format
    :param standardize_signature: For EC, True expects fixed-width r||s;
        False/None expects ASN.1 DER. RSA is unaffected. No format guessing.
    :returns: None on success.
    :raises cryptography.exceptions.InvalidSignature: The signature is invalid.
    :rtype: None
    """
    log.info("account_key__verify >")
    if not isinstance(signature, bytes):
        signature = signature.encode()
    if not isinstance(data, bytes):
        data = data.encode()
    hash_function: Optional[Callable]
    pkey = serialization.load_pem_private_key(key_pem.encode(), None)
    hash_function = pkey_to_crypto_hash_function(pkey)
    if isinstance(pkey, ec.EllipticCurvePrivateKey):
        if TYPE_CHECKING:
            assert hash_function is not None
        if standardize_signature:
            # https://community.letsencrypt.org/t/debugging-pebble-ec-account-keys/231109/3
            # https://github.com/certbot/josepy/blob/2731969a8460a3ae0dcbcdc65be772385eb4a89e/src/josepy/jwa.py#L168
            rlen = josepy.jwk.JWKEC.expected_length_for_curve(pkey.curve)
            if len(signature) != 2 * rlen:
                # Format error - rfc7518 - 3.4 | MUST NOT be shortened to omit any leading zero octets
                raise ValueError("invalid signature")
            asn1sig = asymmetric_utils.encode_dss_signature(
                int.from_bytes(signature[0:rlen], byteorder="big"),
                int.from_bytes(signature[rlen:], byteorder="big"),
            )
            signature = asn1sig
        pkey.public_key().verify(
            signature,
            data,
            ec.ECDSA(hash_function()),
        )
    elif isinstance(
        pkey,
        (
            mldsa.MLDSA44PrivateKey,
            mldsa.MLDSA65PrivateKey,
            mldsa.MLDSA87PrivateKey,
        ),
    ):
        pkey.public_key().verify(
            signature,
            data,
        )
    elif isinstance(pkey, rsa.RSAPrivateKey):
        if TYPE_CHECKING:
            assert hash_function is not None
        pkey.public_key().verify(
            signature,
            data,
            padding.PKCS1v15(),  # type: ignore[arg-type]
            hash_function(),
        )
    else:
        raise ValueError("unsupported private key type")
    return None


def ari__encode_serial_no(serial_no: int) -> str:
    # we need one more byte when aligend due to sign padding
    _serial_url = serial_no.to_bytes((serial_no.bit_length() + 8) // 8, "big")
    serial_url = base64.urlsafe_b64encode(_serial_url).decode("ascii").replace("=", "")
    return serial_url


def ari_construct_identifier(
    cert_pem: str,
) -> str:
    """
    construct an ARI key identifier

    This is quite a PAIN.

    All the relevant info is in the Certificate itself, but requires extended
    parsing as Python libraries overparse or underparse the relevant data
    structures.

    In a first ARI client draft to Certbot, a LetsEncrypt engineer constructs
    an OSCP request to make this data more acessible:
    https://github.com/certbot/certbot/pull/9102/files

    - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509 import ocsp
    import josepy as jose

     def get_renewal_info(self, cert: jose.ComparableX509, issuer: jose.ComparableX509) -> messages.RenewalInfoResource:
            '''Fetch ACME Renewal Information for certificate.
            :param .ComparableX509 cert: The cert whose renewal info should be fetched.
            :param .ComparableX509 issuer: The intermediate which issued the above cert,
                which will be used to uniquely identify the cert in the ARI request.
            '''
            # Rather than compute the serial, issuer key hash, and issuer name hash
            # ourselves, we instead build an OCSP Request and extract those fields.
            builder = ocsp.OCSPRequestBuilder()
            builder = builder.add_certificate(cert, issuer, hashes.SHA1())
            ocspRequest = builder.build()

            # Construct the ARI path from the OCSP CertID sequence.
            key_hash = ocspRequest.issuer_key_hash.hex()
            name_hash = ocspRequest.issuer_name_hash.hex()
            serial = hex(ocspRequest.serial_number)[2:]
            path = f"{key_hash}/{name_hash}/{serial}"

            return self.net.get(self.directory['renewalInfo'].rstrip('/') + '/' + path)
    - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

    I want to avoid the OCSP generation in this routine, because that requires
    having the Intermediate - and that is really out-of-scope for the purposes
    of this function.

    I came up with the same approach as @orangepizza in this Certbot PR:
        https://github.com/certbot/certbot/pull/9945

    Originally I had parsed the data out using `asn1`, but I didn't want to have
    that dependency, so I implemented @orangepizza's idea of discarding the first
    4 bytes, as they are guaranteed to be the tag.

    LetsEncrypt engineer @aarongable doesn't think that is safe enough, and
    believes the data should be fully parsed.

    As a temporary compromise until I weighed options better, I implemented a
    PREFERNCE to utilize asn1 decoding if the package is installed, with a
    FALLBACK to just discarding the first 4 bits if it is not available.

    After implementing that, I realized the underlying issue was using the
    openssl certificate object - which is quite kludgy.  I migrated the function
    to use the cryptography package's Certificate object, which offers a much
    cleaner and more reliable way to extract this data.
    """
    log.info("ari_construct_identifier >")

    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
    except Exception as exc:
        raise CryptographyError(exc)
    akid = None
    try:
        ext = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        akid = ext.value.key_identifier
    except Exception as exc:
        log.debug("Exception", exc)
    if not akid:
        raise ValueError("akid: not found")
    akid_url = base64.urlsafe_b64encode(akid).decode("ascii").replace("=", "")
    serial_no = cert.serial_number
    if not isinstance(serial_no, int):
        raise ValueError("serial: expected integer")
    serial_url = ari__encode_serial_no(serial_no)
    return f"{akid_url}.{serial_url}"


# ------------------------------------------------------------------------------


def pkey_to_crypto_hash_function(
    pkey: "PrivateKeyTypes",
) -> Optional[Callable[[], "HashAlgorithm"]]:
    """Return the signing hash for an account key, or None for ML-DSA."""
    if isinstance(pkey, ec.EllipticCurvePrivateKey):
        if pkey.key_size == 256:
            return hashes.SHA256
        elif pkey.key_size == 384:
            return hashes.SHA384
        elif pkey.key_size == 521:
            return hashes.SHA512
        else:
            raise ValueError(f"unsupported key_size: `{pkey.key_size}`")
    elif isinstance(
        pkey,
        (
            mldsa.MLDSA44PrivateKey,
            mldsa.MLDSA65PrivateKey,
            mldsa.MLDSA87PrivateKey,
        ),
    ):
        return None
    elif isinstance(pkey, rsa.RSAPrivateKey):
        return hashes.SHA256
    raise ValueError("Unsupported pkey type: %s" % type(pkey))


# ==============================================================================


def _format_cryptography_components(
    x509_name: "Name",
) -> str:
    """
    :param data: input


    `get_components()` is somewhat structured
    the following are valid:
    * [('CN', 'Pebble Intermediate CA 601ea1')]
    * [('C', 'US'), ('O', 'Internet Security Research Group'), ('CN', 'ISRG Root X2')]
    * [('C', 'US'), ('O', 'Internet Security Research Group'), ('CN', 'ISRG Root X1')]
    * [('O', 'Digital Signature Trust Co.'), ('CN', 'DST Root CA X3')]
    cert = openssl_crypto.load_certificate(openssl_crypto.FILETYPE_PEM, cert_pem)
    _issuer = cert.get_issuer().get_components()
    _subject = cert.get_subject().get_components()
    """
    # ";".join(["%s=%s" % (i[0], i[1]) for i in x509_name])
    _out = []
    for attr in x509_name:
        _converted = [
            i.decode("utf8") if isinstance(i, bytes) else i
            for i in (attr.rfc4514_attribute_name, attr.value)
        ]
        _out.append("=".join(_converted))
    out = "\n".join(_out).strip()
    return out


def _cryptography__public_key_technology(
    publickey: "CertificatePublicKeyTypes",
) -> Optional[TECHNOLOGY_RETURN_VALUES]:
    """
    :param key: key object
    :type key: instance of
    :returns: If the key is valid, it will return a Tuple wherein
        - The first element is the Key's technology (EC, RSA)
        - The second element is a Tuple with the key's type.
            (RSA, (bits, ))
            (EC, (curve_name, ))

    This does not yet support ML-DSA and might never - it is only called through
        parse_cert
        parse_csr

    Neither of these support ML-DSA yet
    """
    if isinstance(publickey, rsa.RSAPublicKey):
        return ("RSA", (publickey.key_size,))
    elif isinstance(publickey, ec.EllipticCurvePublicKey):
        curve_name = curve_to_nist(publickey.curve.name)
        return ("EC", (curve_name,))
    # TODO: ML-DSA [not yet in cert/csr]
    return None


def _cryptography__public_key_spki_sha256(
    cryptography_publickey: "_PublicKeySPKI",
    as_b64: Optional[bool] = None,
) -> str:
    """
    :param cryptography_publickey: a PublicKey from the cryptography package
    :type cryptography_publickey: cryptography.hazmat.backends.openssl.rsa._RSAPublicKey
    :param as_b64: Should the result be returned in Base64 encoding? default None
    :type as_b64: boolean
    :returns: spki_sha256
    :rtype: str
    """
    _public_bytes = cryptography_publickey.public_bytes(  # type: ignore[union-attr]
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_sha256 = hashlib.sha256(_public_bytes).digest()
    if as_b64:
        spki_sha256 = base64.b64encode(spki_sha256)
    else:
        spki_sha256 = binascii.b2a_hex(spki_sha256)
        spki_sha256 = spki_sha256.upper()
    _spki_sha256 = spki_sha256.decode("utf8")
    return _spki_sha256


def _cryptography__cert_or_req__all_names(
    loaded_cert_or_req: Union["Certificate", "CertificateSigningRequest"],
) -> List[str]:
    cn: Optional[str] = None
    try:
        _cn = loaded_cert_or_req.subject.get_attributes_for_oid(
            x509.oid.NameOID.COMMON_NAME
        )[0].value
        cn = _cn.decode() if isinstance(_cn, bytes) else _cn
    except IndexError:
        pass
    sans: List[str] = []
    try:
        ext = loaded_cert_or_req.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        _sans = ext.value.get_values_for_type(x509.DNSName)
        sans = [san.decode() if isinstance(san, bytes) else san for san in _sans]

    except x509.ExtensionNotFound:
        pass
    if cn is None:
        return sans
    return [cn] + [d for d in sans if d != cn]


def cryptography__cert_and_chain_from_fullchain(fullchain_pem: str) -> Tuple[str, str]:
    """Split fullchain_pem into cert_pem and chain_pem

    :param str fullchain_pem: concatenated cert + chain

    :returns: tuple of string cert_pem and chain_pem
    :rtype: tuple

    :raises errors.Error: If there are less than 2 certificates in the chain.
    """
    # First pass: find the boundary of each certificate in the chain.
    # TODO: This will silently skip over any "explanatory text" in between boundaries,
    # which is prohibited by RFC8555.

    certs = CERT_PEM_REGEX.findall(fullchain_pem)
    if len(certs) < 2:
        raise ValueError(
            "failed to parse fullchain into cert and chain: "
            + "less than 2 certificates in chain"
        )

    # Second pass: for each certificate found, parse it using OpenSSL and re-encode it,
    # with the effect of normalizing any encoding variations (e.g. CRLF, whitespace).
    certs_normalized = []
    for cert_pem in certs:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        certs_normalized.append(cert_pem)

    # Since each normalized cert has a newline suffix, no extra newlines are required.
    return (certs_normalized[0], "".join(certs_normalized[1:]))
