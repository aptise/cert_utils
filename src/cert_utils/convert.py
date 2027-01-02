# stdlib
import base64
import logging
import textwrap
from typing import List

# pypi
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7
import josepy

# locals
from .core import validate_key
from .utils import cleanup_pem_text

# ==============================================================================

log = logging.getLogger("cert_utils")
log.setLevel(logging.INFO)

# ------------------------------------------------------------------------------


def convert_der_to_pem(der_data: bytes) -> str:
    """
    :param der_data: DER encoded string
    :type der_data: str
    :returns: PEM encoded version of the DER Certificate
    :rtype: str
    """
    # PEM is just a b64 encoded DER Certificate with the header/footer
    as_pem = """-----BEGIN CERTIFICATE-----\n{0}\n-----END CERTIFICATE-----\n""".format(
        "\n".join(textwrap.wrap(base64.b64encode(der_data).decode("utf8"), 64))
    )
    return as_pem


def convert_der_to_pem__csr(der_data: bytes) -> str:
    """
    :param der_data: CSR in DER encoding
    :type der_data: str
    :returns: PEM encoded version of the DER encoded CSR
    :rtype: str
    """
    # PEM is just a b64 encoded DER CertificateRequest with the header/footer
    as_pem = """-----BEGIN CERTIFICATE REQUEST-----\n{0}\n-----END CERTIFICATE REQUEST-----\n""".format(
        "\n".join(textwrap.wrap(base64.b64encode(der_data).decode("utf8"), 64))
    )
    return as_pem


def convert_der_to_pem__rsakey(der_data: bytes) -> str:
    """
    :param der_data: RSA Key in DER encoding
    :type der_data: str
    :returns: PEM encoded version of the RSA Key
    :rtype: str
    """
    # PEM is just a b64 encoded DER RSA KEY with the header/footer
    as_pem = """-----BEGIN RSA PRIVATE KEY-----\n{0}\n-----END RSA PRIVATE KEY-----\n""".format(
        "\n".join(textwrap.wrap(base64.b64encode(der_data).decode("utf8"), 64))
    )
    return as_pem


def convert_pem_to_der(pem_data: str) -> bytes:
    """
    :param pem_data: PEM encoded data
    :type pem_data: str
    :returns: DER encoded version of the PEM data
    :rtype: str
    """
    # PEM is just a b64 encoded DER data with the appropiate header/footer
    lines = [_l.strip() for _l in pem_data.strip().split("\n")]
    # remove the BEGIN CERT
    if (
        ("BEGIN CERTIFICATE" in lines[0])
        or ("BEGIN RSA PRIVATE KEY" in lines[0])
        or ("BEGIN PRIVATE KEY" in lines[0])
        or ("BEGIN CERTIFICATE REQUEST" in lines[0])
    ):
        lines = lines[1:]
    if (
        ("END CERTIFICATE" in lines[-1])
        or ("END RSA PRIVATE KEY" in lines[-1])
        or ("END PRIVATE KEY" in lines[-1])
        or ("END CERTIFICATE REQUEST" in lines[-1])
    ):
        lines = lines[:-1]
    stringed = "".join(lines)
    result = base64.b64decode(stringed)
    return result


def convert_pkcs7_to_pems(pkcs7_data: bytes) -> List[str]:
    """
    :param pkcs7_data: pkcs7 encoded Certifcate Chain
    :type pem_data: str
    :returns: list of PEM encoded Certificates in the pkcs7_data
    :rtype: list
    """
    log.info("convert_pkcs7_to_pems >")
    certs_loaded = pkcs7.load_der_pkcs7_certificates(pkcs7_data)
    certs_bytes = [
        cert.public_bytes(serialization.Encoding.PEM) for cert in certs_loaded
    ]
    certs_string = [cert.decode("utf8") for cert in certs_bytes]
    certs_string = [cleanup_pem_text(cert) for cert in certs_string]
    return certs_string


def convert_lejson_to_pem(pkey_jsons: str) -> str:
    """
    input is a json string

    :param pkey_jsons: LetsEncrypt JSON formatted Key
    :type pkey_jsons: str
    :returns: Key in PEM Encoding
    :rtype: str
    """
    log.info("convert_lejson_to_pem >")

    pkey = josepy.JWKRSA.json_loads(pkey_jsons)
    as_pem = pkey.key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    as_pem = as_pem.decode("utf8")
    as_pem = cleanup_pem_text(as_pem)
    validate_key(key_pem=as_pem)
    return as_pem
