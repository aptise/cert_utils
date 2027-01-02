"""Account key signing and verification tests."""

from pathlib import Path
from typing import Optional
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import utils
import pytest

from cert_utils import core
from ._utils import PARAMS_ALG_ALL


@pytest.fixture(scope="module", params=PARAMS_ALG_ALL)
def account_key(request: pytest.FixtureRequest) -> tuple[str, Optional[int], str]:
    key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, mldsa.MLDSA44PrivateKey]
    if request.param.startswith("rsa"):
        key_size = int(request.param[-4:])
        key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        width = None
    elif request.param.startswith("p"):
        curves = {
            "p256": ec.SECP256R1(),
            "p384": ec.SECP384R1(),
            "p521": ec.SECP521R1(),
        }
        key = ec.generate_private_key(curves[request.param])
        width = (key.key_size + 7) // 8
    elif request.param.startswith("ml-dsa"):
        keyclasses = {
            "ml-dsa-44": mldsa.MLDSA44PrivateKey,
            # "ml-dsa-65": mldsa.MLDSA65PrivateKey,
            # "ml-dsa-87": mldsa.MLDSA87PrivateKey,
        }
        _keyclass = keyclasses[request.param]
        key = _keyclass.generate()
        width = None
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return pem, width, request.param


@pytest.mark.parametrize("standardized", [False, True])
def test_account_signature_round_trip(
    account_key: tuple[str, Optional[int], str], standardized: bool
) -> None:
    """Sign and verify with each supported account key and signature format."""
    pem, width, _param = account_key
    signature = core.account_key__sign(
        "message", pem, standardize_signature=standardized
    )
    if width is not None:
        if standardized:
            assert len(signature) == width * 2
        else:
            utils.decode_dss_signature(signature)
    core.account_key__verify(
        signature, b"message", pem, standardize_signature=standardized
    )
    with pytest.raises(InvalidSignature):
        core.account_key__verify(
            signature, b"changed", pem, standardize_signature=standardized
        )
    if width is not None:
        with pytest.raises((ValueError, InvalidSignature)):
            core.account_key__verify(
                signature, b"message", pem, standardize_signature=not standardized
            )


def test_wrong_key_is_rejected(account_key: tuple[str, Optional[int], str]) -> None:
    pem, width, _param = account_key
    if width is None:
        wrong_pem = (
            Path(__file__).parent / "test_data/unit_tests/cert_001/privkey.pem"
        ).read_text()
    else:
        curve = {
            32: ec.SECP256R1(),
            48: ec.SECP384R1(),
            66: ec.SECP521R1(),
        }[width]
        wrong = ec.generate_private_key(curve)
        wrong_pem = wrong.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
    signature = core.account_key__sign(b"message", pem)
    with pytest.raises(InvalidSignature):
        core.account_key__verify(signature, b"message", wrong_pem)
