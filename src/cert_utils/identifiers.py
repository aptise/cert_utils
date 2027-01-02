"""Typed certificate identities; SAN kind is never inferred from its text."""

from __future__ import annotations

import ipaddress
from typing import List
from typing import TYPE_CHECKING
from typing import Union

from cryptography import x509
from typing_extensions import Literal
from typing_extensions import TypedDict

if TYPE_CHECKING:
    from cryptography.x509 import Certificate
    from cryptography.x509 import CertificateSigningRequest


class Identifier(TypedDict):
    """An explicit DNS SAN or IP SAN with its canonical string value."""

    type: Literal["dns", "ip"]
    value: str


def _identifiers(
    loaded: Union[Certificate, CertificateSigningRequest],
) -> List[Identifier]:
    """Use SANs authoritatively; retain DNS CN fallback only when SAN is absent."""
    result: List[Identifier] = []
    try:
        extension = loaded.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except x509.ExtensionNotFound:
        for attribute in loaded.subject.get_attributes_for_oid(
            x509.NameOID.COMMON_NAME
        )[:1]:
            value = attribute.value
            result.append(
                {
                    "type": "dns",
                    "value": (
                        value.decode() if isinstance(value, bytes) else value
                    ).lower(),
                }
            )
    else:
        for name in extension.value:
            if isinstance(name, x509.DNSName):
                result.append({"type": "dns", "value": name.value.lower()})
            elif isinstance(name, x509.IPAddress):
                result.append(
                    {"type": "ip", "value": str(ipaddress.ip_address(str(name.value)))}
                )
    return _deduplicate(result)


def _deduplicate(values: List[Identifier]) -> List[Identifier]:
    """Return deterministic identities, retaining DNS/IP distinctions."""
    unique = {(item["type"], item["value"]): item for item in values}
    return [unique[key] for key in sorted(unique)]


def parse_cert_identifiers(cert_pem: str) -> List[Identifier]:
    """Return typed certificate SANs, without flattening IP SANs into DNS names."""
    return _identifiers(x509.load_pem_x509_certificate(cert_pem.encode()))


def parse_csr_identifiers(csr_pem: str) -> List[Identifier]:
    """Return typed CSR SANs using the same identity rules as certificates."""
    return _identifiers(x509.load_pem_x509_csr(csr_pem.encode()))
