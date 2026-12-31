"""UI regressions that can be checked without opening a window."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import customtkinter as ctk
import pytest

from app.core.password_utils import check_password_strength
from app.ui import main_window, password_generator
from app.ui.emergency_dialogs import EmergencyRecoveryDialog
from app.ui.lock_screen import LockScreen
from app.ui.login_window import LoginWindow
from app.ui.main_window import CredentialDialog, MainWindow, browser_url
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


def test_closing_the_lock_screen_quits_without_unlocking(monkeypatch):
    monkeypatch.setattr(ctk.CTkToplevel, "__init__", lambda self, master: None)
    for name in ("title", "geometry", "resizable", "configure", "attributes", "after"):
        monkeypatch.setattr(LockScreen, name, lambda *a, **k: None)
    handlers, calls = {}, []
    monkeypatch.setattr(LockScreen, "protocol", lambda self, name, func: handlers.update({name: func}))
    LockScreen(None, None, lambda key: calls.append("unlock"), lambda: calls.append("quit"))
    handlers["WM_DELETE_WINDOW"]()          # window X and Alt+F4
    assert calls == ["quit"]


def test_vault_window_gives_the_lock_screen_its_own_close_handler(monkeypatch):
    lock_screen = MagicMock()
    monkeypatch.setattr(main_window, "LockScreen", lock_screen)
    window = MagicMock(lock_screen=None, clipboard_clear_job=None)
    window.winfo_children.return_value = []
    MainWindow._lock_application(window)
    assert lock_screen.call_args.kwargs["quit_callback"] is window._on_closing


def test_quitting_clears_the_clipboard_and_never_reveals_the_vault():
    window = MagicMock(clipboard_clear_job="after#1")
    MainWindow._on_closing(window)
    window._clear_clipboard.assert_called_once_with()
    window.destroy.assert_called_once_with()
    window.deiconify.assert_not_called()


def _save_item(monkeypatch, initial_password, password):
    """Runs the item dialog's Save; returns (result, warnings shown)."""
    warnings = []
    monkeypatch.setattr(main_window.messagebox, "showwarning", lambda title, *a, **k: warnings.append(title))
    monkeypatch.setattr(main_window.messagebox, "askyesno", lambda title, *a, **k: bool(warnings.append(title)))
    field = lambda value: SimpleNamespace(get=lambda *a: value)
    dialog = SimpleNamespace(
        service_entry=field("s"), username_entry=field("u"), url_entry=field(""), notes_box=field("new note"),
        password_var=field(password), initial_password=initial_password, result=None,
        lift=lambda: None, focus=lambda: None, _url_finding=lambda: None, _close=lambda: None,
    )
    CredentialDialog._save(dialog)
    return dialog.result, warnings


@pytest.mark.parametrize("password", ["Ab1!xyz", "abc", "lowercase-only"])
def test_saved_password_need_not_meet_the_rules_to_edit_an_item(monkeypatch, password):
    assert _save_item(monkeypatch, password, password) == (("s", "u", password, "new note", ""), [])


@pytest.mark.parametrize("initial_password, password, warning", [
    ("", "Ab1!xyz", "Too Short"),                   # new item
    ("Ab1!xyz", "Ab1!xyw", "Too Short"),            # changed, still short
    ("Ab1!xyzQ-long", "Ab1!xyz", "Too Short"),      # shortened
    ("Ab1!xyz", "lowercase-only", "Weak Password"),
])
def test_new_or_changed_password_still_follows_the_rules(monkeypatch, initial_password, password, warning):
    assert _save_item(monkeypatch, initial_password, password) == (None, [warning])


def test_short_password_is_still_rated_weak():
    assert check_password_strength("Ab1!xyz")[0] < 3      # the vault list badges anything below 3 as Weak


@pytest.fixture
def hidden_root():
    """A withdrawn root: widgets report their requested size without anything being shown."""
    root = ctk.CTk()
    root.withdraw()
    yield root
    root.destroy()


def test_security_tiles_move_to_two_rows_instead_of_clipping(monkeypatch, hidden_root):
    handlers = []
    monkeypatch.setattr(ctk.CTkFrame, "bind", lambda self, _sequence, func, add=True: handlers.append(func))
    container = ctk.CTkFrame(hidden_root)
    MainWindow._build_metric_tiles(container, MainWindow._security_stats([]))
    hidden_root.update_idletasks()
    cards = container.winfo_children()[0]
    tiles = [w for w in cards.winfo_children() if isinstance(w, main_window.StatCard)]
    widest = max(tile.winfo_reqwidth() for tile in tiles)
    one_row = 6 * (widest + cards._apply_widget_scaling(12))

    for width, rows in ((one_row, [0] * 6), (one_row - 1, [0, 0, 0, 1, 1, 1]), (one_row, [0] * 6)):
        handlers[0](SimpleNamespace(width=width))
        assert [tile.grid_info()["row"] for tile in tiles] == rows
    # Three across fit the content area of the narrowest window
    assert 3 * widest < cards._apply_widget_scaling(1000 - main_window.SIDEBAR_WIDTH - 100)


def test_three_entered_shares_fit_the_recovery_list(hidden_root):
    frame = ctk.CTkFrame(hidden_root)
    dialog = SimpleNamespace(list_frame=frame, rows=[], ROW_WIDTH=EmergencyRecoveryDialog.ROW_WIDTH,
                             _validate_row=lambda i: None, _recover=lambda: None)
    for _ in range(3):
        EmergencyRecoveryDialog._add_row(dialog, focus=False)
    for _, message in dialog.rows:
        message.configure(text="✓  Valid · share 1 of 5")
    hidden_root.update_idletasks()
    assert frame.winfo_reqheight() <= frame._apply_widget_scaling(EmergencyRecoveryDialog.LIST_HEIGHT)
