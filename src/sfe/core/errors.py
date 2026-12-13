"""Exceptions raised by the encryption core.

Every message is safe to show to a user: no secrets, no key material,
no internal paths beyond the file the user picked.
"""


class CryptoError(Exception):
    """Base class for every expected failure in the core."""


class InvalidFileFormatError(CryptoError):
    """The file is not an encrypted file made by this app."""


class UnsupportedVersionError(CryptoError):
    """The file was made by a newer version of the app."""


class WrongPasswordError(CryptoError):
    """The password does not match the one the file was encrypted with."""


class CorruptedFileError(CryptoError):
    """Authentication failed: the file is damaged, truncated or was modified."""


class OperationCancelledError(CryptoError):
    """The user cancelled. Partial output has already been removed."""


class KdfUnavailableError(CryptoError):
    """The key-derivation function a file needs is not available here."""


class InvalidKeyError(CryptoError):
    """A public or private key is malformed, damaged or of an unknown kind."""


class NotARecipientError(CryptoError):
    """The file was encrypted to public keys, and none of them is yours."""


class WrongModeError(CryptoError):
    """A password was given for a public-key file, or a key for a password file."""
