"""Qt-free encryption core. Everything the GUI and the CLI share lives here."""

from sfe.core.engine import (
    DecryptResult,
    EncryptResult,
    FileInfo,
    decrypt,
    encrypt_file,
    encrypt_folder,
    inspect,
    is_encrypted_file,
)
from sfe.core.errors import (
    CorruptedFileError,
    CryptoError,
    InvalidFileFormatError,
    OperationCancelledError,
    UnsupportedVersionError,
    WrongPasswordError,
)
from sfe.core.kdf import KdfParams, SecurityLevel, default_params

__all__ = [
    "CorruptedFileError",
    "CryptoError",
    "DecryptResult",
    "EncryptResult",
    "FileInfo",
    "InvalidFileFormatError",
    "KdfParams",
    "OperationCancelledError",
    "SecurityLevel",
    "UnsupportedVersionError",
    "WrongPasswordError",
    "decrypt",
    "default_params",
    "encrypt_file",
    "encrypt_folder",
    "inspect",
    "is_encrypted_file",
]
