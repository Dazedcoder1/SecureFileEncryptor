import json

import pytest

from sfe.storage.history import History
from sfe.storage.settings import Settings, SettingsStore


def test_settings_defaults_and_persist(tmp_path):
    store = SettingsStore(tmp_path)
    assert store.settings == Settings()
    assert store.settings.keep_history is False  # privacy by default
    store.update(theme="dark", hide_names=True)
    again = SettingsStore(tmp_path)
    assert again.settings.theme == "dark" and again.settings.hide_names


def test_settings_bad_file(tmp_path):
    (tmp_path / "settings.json").write_text("{not json")
    assert SettingsStore(tmp_path).settings == Settings()
    (tmp_path / "settings.json").write_text(json.dumps({"theme": "neon", "history_limit": True, "extra": 1}))
    s = SettingsStore(tmp_path).settings
    assert s.theme == "system" and s.history_limit == 200


def test_settings_unknown_key(tmp_path):
    with pytest.raises(KeyError):
        SettingsStore(tmp_path).update(nope=1)


def test_history(tmp_path):
    h = History(tmp_path)
    h.add("encrypt", "100%_done.txt", 10, True)
    h.add("decrypt", "other.sfep", 0, False, "The password is incorrect for this file.")
    assert [e.name for e in h.entries()] == ["other.sfep", "100%_done.txt"]
    assert [e.name for e in h.entries(search="%_")] == ["100%_done.txt"]  # wildcards are literal
    h.prune(1)
    assert len(h.entries()) == 1
    h.clear()
    assert h.entries() == []
