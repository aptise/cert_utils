# stdlib
import datetime
from enum import Enum
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple
from typing import Union

# pypi
from typing_extensions import Literal
from typing_extensions import TypedDict

# locals
from . import core

# ==============================================================================


class AccountKeyData(object):
    """
    An object encapsulating Account Key data
    """

    key_pem: str
    key_pem_filepath: Optional[str]
    jwk: Dict[str, str]
    thumbprint: str
    alg: str

    def __init__(
        self,
        key_pem: str,
        key_pem_filepath: Optional[str] = None,
    ) -> None:
        """
        :param key_pem: (required) A PEM encoded RSA key
        :param key_pem_filepath: (optional) The filepath of a PEM encoded RSA key
        """
        self.key_pem = key_pem
        self.key_pem_filepath = key_pem_filepath

        _jwk, _thumbprint, _alg = core.account_key__parse(
            key_pem=key_pem,
            key_pem_filepath=key_pem_filepath,
        )
        self.jwk = _jwk
        self.thumbprint = _thumbprint
        self.alg = _alg


# - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -


class _mixin_mapping(object):
    """handles a mapping of db codes/constants"""

    _mapping: Dict[int, str]
    _mapping_reverse: Dict[str, int]

    @classmethod
    def as_string(cls, mapping_id: int) -> str:
        if mapping_id in cls._mapping:
            return cls._mapping[mapping_id]
        return "unknown"

    @classmethod
    def from_string(cls, mapping_text: str) -> int:
        if not hasattr(cls, "_mapping_reverse"):
            cls._mapping_reverse = {v: k for k, v in cls._mapping.items()}
        return cls._mapping_reverse[mapping_text]


# see https://community.letsencrypt.org/t/issuing-for-common-rsa-key-sizes-only/133839
# see https://letsencrypt.org/docs/integration-guide/
ALLOWED_BITS_RSA = [2048, 3072, 4096]
ALLOWED_CURVES_ECDSA = ["P-256", "P-384", "P-521"]
ALLOWED_VARIANTS_MLDSA = [
    44,
]  # TODO: ML-DSA [support 65/87 once upstream support happens]


class KeyTechnology(_mixin_mapping):
    """
    What kind of Certificate/Key is this?
    """

    # General Types
    RSA = 1
    EC = 2
    ML_DSA = 3

    # Specifics
    RSA_2048 = 11
    RSA_3072 = 12
    RSA_4096 = 13
    EC_P256 = 24
    EC_P384 = 25
    EC_P521 = 26
    ML_DSA_44 = 31
    ML_DSA_65 = 65
    ML_DSA_87 = 87

    _mapping = {
        1: "RSA",
        2: "EC",
        3: "ML_DSA",
        11: "RSA_2048",
        12: "RSA_3072",
        13: "RSA_4096",
        24: "EC_P256",
        25: "EC_P384",
        26: "EC_P521",
        31: "ML_DSA_44",
        32: "ML_DSA_65",
        33: "ML_DSA_87",
    }

    @classmethod
    def to_new_args(cls, id_: int) -> "NewKeyArgs":
        kwargs: "NewKeyArgs" = {}
        if id_ in (cls.RSA, cls.RSA_2048, cls.RSA_3072, cls.RSA_4096):
            kwargs["key_technology_id"] = KeyTechnologyEnum.RSA
            if id_ == cls.RSA_2048:
                kwargs["rsa_bits"] = 2048
            elif id_ == cls.RSA_3072:
                kwargs["rsa_bits"] = 3072
            elif id_ == cls.RSA_4096:
                kwargs["rsa_bits"] = 4096
        elif id_ in (cls.EC, cls.EC_P256, cls.EC_P384, cls.EC_P521):
            kwargs["key_technology_id"] = KeyTechnologyEnum.EC
            if id_ == cls.EC_P256:
                kwargs["ec_curve"] = "P-256"
            elif id_ == cls.EC_P384:
                kwargs["ec_curve"] = "P-384"
            elif id_ == cls.EC_P521:
                kwargs["ec_curve"] = "P-521"
        elif id_ in (cls.ML_DSA_44, cls.ML_DSA_65, cls.ML_DSA_87):
            kwargs["key_technology_id"] = KeyTechnologyEnum.ML_DSA
            if id_ == cls.ML_DSA_44:
                kwargs["ml_dsa_variant"] = 44
            elif id_ == cls.ML_DSA_65:
                kwargs["ml_dsa_variant"] = 65
            elif id_ == cls.ML_DSA_87:
                kwargs["ml_dsa_variant"] = 87
        else:
            raise ValueError("unknown id: %s" % id_)
        return kwargs


class KeyTechnologyEnum(Enum):
    # this is used for typing
    RSA = KeyTechnology.RSA
    EC = KeyTechnology.EC
    ML_DSA = KeyTechnology.ML_DSA

    RSA_2048 = KeyTechnology.RSA_2048
    RSA_3072 = KeyTechnology.RSA_3072
    RSA_4096 = KeyTechnology.RSA_4096
    EC_P256 = KeyTechnology.EC_P256
    EC_P384 = KeyTechnology.EC_P384
    EC_P521 = KeyTechnology.EC_P521
    ML_DSA_44 = KeyTechnology.ML_DSA_44
    ML_DSA_65 = KeyTechnology.ML_DSA_65
    ML_DSA_87 = KeyTechnology.ML_DSA_87


class NewKeyArgs(TypedDict, total=False):
    key_technology_id: Union[
        Literal[KeyTechnologyEnum.RSA, KeyTechnologyEnum.EC, KeyTechnologyEnum.ML_DSA],
        Literal[1, 2, 3],
    ]
    rsa_bits: Optional[Literal[2048, 3072, 4096]]
    ec_curve: Optional[Literal["P-256", "P-384", "P-521"]]
    ml_dsa_variant: Optional[Literal[44, 65, 87]]


class CertificateData(TypedDict):
    issuer: str
    subject: str
    startdate: datetime.datetime
    enddate: datetime.datetime
    SubjectAlternativeName: Optional[List[str]]
    key_technology: Optional[Tuple[str, Tuple[Union[int, str], ...]]]
    fingerprint_sha1: str
    spki_sha256: Optional[str]
    issuer_uri: Optional[str]
    authority_key_identifier: Optional[str]
    serial: Optional[int]


class CSRData(TypedDict):
    subject: Optional[str]
    SubjectAlternativeName: List[str]
    key_technology: Optional[Tuple[str, Tuple[Union[int, str], ...]]]
    spki_sha256: Optional[str]


KeyData = TypedDict(
    "KeyData",
    {
        "key_technology": Optional[Union[str, Tuple[str, Tuple[Union[int, str], ...]]]],
        "text": Optional[str],
        # Deprecated, RSA-only: use spki_sha256 for key relationships.
        "modulus_md5": Optional[str],
        "key_technology_basic": Optional[str],
        "spki_sha256": Optional[str],
        "XX-modulus_md5": str,
        "XX-check": str,
    },
    total=False,
)

KeyData.__doc__ = """Key metadata; modulus_md5 is deprecated and RSA-only.

Use spki_sha256 for RSA/EC relationships. The legacy modulus_md5 field remains
for compatibility; its digest values are not interchangeable with SPKI hashes.
"""
