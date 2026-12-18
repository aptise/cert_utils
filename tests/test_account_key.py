"""Cross-backend signature tests: OpenSSL calls always use psutil.Popen."""

from typing import Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from cert_utils.model import AccountKeyData
from ._utils import PARAMS_ALG_ALL
from ._utils import PARAMS_ALG_EC
from ._utils import PARAMS_ALG_RSA


@pytest.fixture(scope="module", params=PARAMS_ALG_ALL)
def account_key(request):
    key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]
    if request.param.startswith("rsa"):
        key_size = int(request.param[-4:])
        key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        width = None
    else:
        curves = {
            "p256": ec.SECP256R1(),
            "p384": ec.SECP384R1(),
            "p521": ec.SECP521R1(),
        }
        key = ec.generate_private_key(curves[request.param])
        width = (key.key_size + 7) // 8
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return pem, width, request.param


def test_AccountKeyData(account_key):
    pem, _width, param = account_key

    accountKeyData = AccountKeyData(key_pem=pem)
    crypto_key = serialization.load_pem_private_key(pem.encode(), password=None)

    if param in PARAMS_ALG_EC:
        size = int(param[-3:])
        assert crypto_key.key_size == size

        assert accountKeyData.jwk["crv"] == "P-%s" % size
        assert accountKeyData.jwk["kty"] == "EC"

        _ec_size_2_alg = {
            256: "ES256",
            384: "ES384",
            521: "ES512",
        }

        assert accountKeyData.alg == _ec_size_2_alg[size]

    elif param in PARAMS_ALG_RSA:
        size = int(param[-4:])
        assert crypto_key.key_size == size

        assert accountKeyData.jwk["kty"] == "RSA"
        assert accountKeyData.alg == "RS256"
    else:
        raise ValueError(f"unknown param: `{param}`")
