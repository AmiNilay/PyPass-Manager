# password_manager/app/ui/view_password_dialog.py
"""
Shows one decrypted password for a short time, then closes itself.
"""
from typing import Callable

import customtkinter as ctk

from config import settings
from app.ui.theme import TEXT_PRIMARY, TEXT_MUTED, INPUT_BG, BUTTON_RADIUS, FONT_MONO, FONT_SMALL
from app.ui.widgets import dialog_card, dialog_header, dialog_buttons, center_over, release_grab

VIEW_WRAP = 340   # content width inside the card


class ViewPasswordDialog(ctk.CTkToplevel):
    """Modal password view. copy_callback() copies the password and returns whether it worked."""

    def __init__(self, parent, service: str, password: str, copy_callback: Callable[[], bool]):
        super().__init__(parent)
        self.copy_callback = copy_callback
        self._remaining = max(1, settings.VIEW_PASSWORD_TIMEOUT_MS // 1000)
        self._jobs = {}
        self.title("View Password")
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        main = dialog_card(self)
        dialog_header(main, "Password", service, wrap=VIEW_WRAP)
        box = ctk.CTkFrame(main, fg_color=INPUT_BG, corner_radius=BUTTON_RADIUS)
        box.pack(fill="x", pady=(10, 0))
        self.password_label = ctk.CTkLabel(box, text=password, font=FONT_MONO, text_color=TEXT_PRIMARY,
                                           width=VIEW_WRAP, wraplength=VIEW_WRAP - 28, justify="left",
                                           anchor="w")
        self.password_label.pack(fill="x", padx=14, pady=12)
        self.status_label = ctk.CTkLabel(main, text="", font=FONT_SMALL, text_color=TEXT_MUTED,
                                         anchor="w", height=20)
        self.status_label.pack(fill="x", pady=(8, 0))
        dialog_buttons(main, "Copy", self._copy, self.destroy, cancel_text="Close")

        self.bind("<Escape>", lambda e: self.destroy())
        self._copied = False
        self._show_status()
        self._jobs["tick"] = self.after(1000, self._tick)
        self._jobs["center"] = self.after(50, lambda: center_over(self, self.master))
        self._jobs["grab"] = self.after(100, self._grab)

    def _grab(self):
        try:
            self.grab_set()
            self.focus_force()
        except Exception:
            pass

    def _show_status(self):
        text = f"Closes in {self._remaining}s"
        if self._copied:
            text = f"Copied, clipboard clears in {settings.CLIPBOARD_TIMEOUT // 1000}s  ·  {text}"
        self.status_label.configure(text=text)

    def _tick(self):
        self._remaining -= 1
        if self._remaining <= 0:
            self.destroy()
            return
        self._show_status()
        self._jobs["tick"] = self.after(1000, self._tick)

    def _copy(self):
        if self.copy_callback():
            self._copied = True
            self._show_status()
        else:
            self.status_label.configure(text="Couldn't copy to the clipboard.")

    def destroy(self):
        for job in getattr(self, "_jobs", {}).values():
            try:
                self.after_cancel(job)
            except Exception:
                pass
        self._jobs = {}
        self.copy_callback = None
        release_grab(self)
        super().destroy()
