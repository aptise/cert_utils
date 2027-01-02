class CertUtilsError(Exception):
    """
    base class for Exceptions
    introduced for migration to Cryptography from OpenSSL backends
    """

    pass


class CertUtilsError_CsrGeneration(CertUtilsError):
    pass


class CertUtilsError_InvalidKey(CertUtilsError):
    pass


class CertUtilsError_InvalidCSR(CertUtilsError):
    pass


class CertUtilsError_InvalidCertificate(CertUtilsError):
    pass


class CryptographyError(CertUtilsError):
    pass


class ToDo(CertUtilsError):
    # raised when this is something for us to do
    pass
