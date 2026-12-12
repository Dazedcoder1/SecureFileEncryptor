import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402

from sfe.core.kdf import KDF_ARGON2ID, KDF_SCRYPT, KdfParams, argon2_available  # noqa: E402

PASSWORD = b"correct horse battery staple"


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SFE_DATA_DIR", str(tmp_path / "appdata"))


@pytest.fixture
def fast_params():
    """Cheap KDF settings so the suite stays fast. Real defaults are tested separately."""
    if argon2_available():
        return KdfParams(KDF_ARGON2ID, 1, 8 * 1024, 1)
    return KdfParams(KDF_SCRYPT, 14, 8, 1)


@pytest.fixture
def password():
    return PASSWORD
