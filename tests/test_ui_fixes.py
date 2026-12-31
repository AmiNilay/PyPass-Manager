"""UI regressions that can be checked without opening a window."""

from types import SimpleNamespace

import pytest

from app.ui import password_generator
from app.ui.login_window import LoginWindow
from app.ui.main_window import browser_url
from app.ui.password_generator import PasswordGeneratorWindow


@pytest.mark.parametrize("vault_key, launched", [(b"key", False), (None, True)])
def test_repeated_submit_is_ignored_once_unlocked(vault_key, launched):
    # No other attributes: touching the entry or the database would raise AttributeError.
    window = SimpleNamespace(vault_key=vault_key, _main_window_launched=launched)
    assert LoginWindow._perform_action(window) is None


def test_generator_copy_is_timed_by_the_vault_window(monkeypatch):
    monkeypatch.setattr(password_generator.pyperclip, "copy", lambda _: pytest.fail("copied directly"))
    copied = []
    dialog = SimpleNamespace(
        _current="s3cret", _copied_value=None, _flash=lambda *a: None,
        master=SimpleNamespace(_copy_to_clipboard=lambda text, label: copied.append(text) or True),
    )
    PasswordGeneratorWindow._copy(dialog)
    assert copied == ["s3cret"]
    assert dialog._copied_value is None     # so closing the dialog leaves the clipboard alone


@pytest.mark.parametrize("saved, opened", [
    ("github.com", "https://github.com"),
    (" example.com/login ", "https://example.com/login"),
    ("http://intranet", "http://intranet"),
    ("https://github.com", "https://github.com"),
])
def test_saved_address_is_opened_as_a_web_address(saved, opened):
    assert browser_url(saved) == opened
