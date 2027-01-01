"""
bridge until josepy supports these
"""

from typing import Optional
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
import josepy as jose
from josepy import errors, json_util, jwa, jwk


class _JWAMLDSA44(jwa.JWASignature):

    def __init__(self, name: str = "ML-DSA-44"):
        super().__init__(name)

    def sign(self, key: mldsa.MLDSA44PrivateKey, msg: bytes) -> bytes:
        if not isinstance(key, mldsa.MLDSA44PrivateKey):
            raise errors.Error(f"Expected MLDSA44PrivateKey, got {type(key)}")
        return key.sign(msg)

    def verify(
        self,
        key: Union[mldsa.MLDSA44PublicKey, mldsa.MLDSA44PrivateKey],
        msg: bytes,
        sig: bytes,
    ) -> bool:
        pub_key = key.public_key() if isinstance(key, mldsa.MLDSA44PrivateKey) else key
        if not isinstance(pub_key, mldsa.MLDSA44PublicKey):
            raise errors.Error(f"Expected MLDSA44PublicKey, got {type(pub_key)}")
        try:
            pub_key.verify(sig, msg)
            return True
        except InvalidSignature:
            return False


MLDSA44 = jwa.JWASignature.register(_JWAMLDSA44())


@jwk.JWK.register
class JWKMLDSA44(jwk.JWK):
    typ = "AKP"
    cryptography_key_types = (
        mldsa.MLDSA44PrivateKey,
        mldsa.MLDSA44PublicKey,
    )
    _required_members = required = ("alg", "kty", "pub")

    alg: str = json_util.field("alg", default="ML-DSA-44")
    pub: str = json_util.field(
        "pub", encoder=jose.encode_b64jose, decoder=jose.decode_b64jose
    )
    priv: Optional[bytes] = json_util.field(
        "priv",
        omitempty=True,
        default=None,
        encoder=jose.encode_b64jose,
        decoder=jose.decode_b64jose,
    )

    def __init__(self, **kwargs):
        key = kwargs.pop("key", None)
        if key is not None:
            if isinstance(key, mldsa.MLDSA44PrivateKey):
                kwargs["pub"] = key.public_key().public_bytes_raw()
                kwargs["priv"] = key.private_bytes_raw()
            elif isinstance(key, mldsa.MLDSA44PublicKey):
                kwargs["pub"] = key.public_bytes_raw()
            else:
                raise errors.Error(f"Unsupported key type: {type(key)}")
        super().__init__(**kwargs)
        if self.alg != "ML-DSA-44":
            raise errors.DeserializationError(f"Unsupported AKP alg: {self.alg}")

    @property
    def key(self) -> Union[mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey]:
        if self.priv is not None:
            return mldsa.MLDSA44PrivateKey.from_seed_bytes(self.priv)
        return mldsa.MLDSA44PublicKey.from_public_bytes(self.pub.encode())

    def public_key(self) -> "JWKMLDSA44":
        return type(self)(alg=self.alg, pub=self.pub)
