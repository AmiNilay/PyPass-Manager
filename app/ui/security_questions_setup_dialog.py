# password_manager/app/ui/security_questions_setup_dialog.py
"""
Dialog for choosing, replacing or turning off the optional security questions used for vault recovery.
"""
import logging
from tkinter import messagebox

import customtkinter as ctk

from config import settings
from app.core.database import PasswordDatabase
from app.ui.master_password_prompt import MasterPasswordPrompt
from app.ui.theme import (SURFACE_ACTIVE, BORDER_STRONG, TEXT_PRIMARY, TEXT_SECONDARY, INPUT_BG,
                          ACCENT_SOFT, FONT_BODY, FONT_SMALL, BUTTON_RADIUS, INPUT_HEIGHT, BTN_DANGER)
from app.ui.widgets import (dialog_card, dialog_header, dialog_buttons,
                            password_entry, status_label, center_over, release_grab)

SQ_WIDTH = 420                      # content width inside the card
PLACEHOLDER_Q = "Select a question..."
NO_RECOVERY_WARNING = ("Without security questions or an Emergency Access kit, a forgotten master "
                       "password cannot be recovered and your vault is lost.")


class SecurityQuestionsSetupDialog(ctk.CTkToplevel):
    """Saves security questions; notifies the parent via _security_questions_setup_done/_cancelled."""

    def __init__(self, parent, db: PasswordDatabase, vault_key: bytes):
        super().__init__(parent)
        self.db = db
        self.vault_key = vault_key
        self.parent_window = parent
        # Replacing existing questions: closing without saving keeps the old ones
        try:
            method = self.db.recovery_method()
        except Exception:
            method = None
        self.replacing_existing = method == "recover"
        self.can_turn_off = method is not None
        # A transient of a withdrawn window is hidden too (LoginWindow withdraws itself first)
        try:
            if parent is not None and parent.winfo_viewable():
                self.transient(parent)
        except Exception:
            pass
        self.title("Security Questions Setup")
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self._on_closing_warning)
        self.grab_set()
        self.lift()
        self.focus()
        self.questions_widgets = []
        self.setup_complete = False
        self.after(1, self._create_widgets)
        self.after(50, lambda: center_over(self, self.master))

    def _on_closing_warning(self):
        if not self.setup_complete:
            if self.replacing_existing:
                confirmed = messagebox.askyesno("Discard Changes",
                                                "Close without saving?\n"
                                                "Your existing security questions will be kept.",
                                                parent=self)
            else:
                confirmed = messagebox.askyesno("Continue without security questions?",
                                                f"{NO_RECOVERY_WARNING}\n\n"
                                                "You can set them up later from the sidebar.\n"
                                                "Continue without them?",
                                                icon='warning', parent=self)
            if confirmed:
                release_grab(self)
                self.destroy()
                if hasattr(self.parent_window, '_security_questions_setup_cancelled'):
                    self.parent_window._security_questions_setup_cancelled()
        else:
            release_grab(self)
            self.destroy()

    def _create_widgets(self):
        main = dialog_card(self)
        n = settings.NUMBER_OF_SECURITY_QUESTIONS_TO_SET
        dialog_header(main, "Security questions (optional)",
                      f"Choose and answer {n} questions. If you forget your master password, all "
                      f"{n} answers together let you set a new one. Capitalisation and extra "
                      "spaces don't matter.", wrap=SQ_WIDTH)
        banner = ctk.CTkFrame(main, fg_color=ACCENT_SOFT, corner_radius=BUTTON_RADIUS)
        banner.pack(fill="x", pady=(10, 0))
        ctk.CTkLabel(banner, text="Answers that others can guess or look up weaken your vault, so "
                                  "made-up answers are safer. Emergency Access is a stronger option. "
                                  + NO_RECOVERY_WARNING,
                     font=FONT_SMALL, text_color=TEXT_SECONDARY, wraplength=SQ_WIDTH - 24,
                     justify="left", anchor="w").pack(fill="x", padx=12, pady=8)

        question_options = [PLACEHOLDER_Q] + settings.PREDEFINED_SECURITY_QUESTIONS

        for i in range(n):
            q_var = ctk.StringVar(value=question_options[0])
            q_menu = ctk.CTkOptionMenu(main, variable=q_var, values=question_options,
                                       width=SQ_WIDTH, height=INPUT_HEIGHT, font=FONT_BODY,
                                       dropdown_font=FONT_BODY, fg_color=INPUT_BG,
                                       button_color=SURFACE_ACTIVE, button_hover_color=BORDER_STRONG,
                                       text_color=TEXT_PRIMARY, corner_radius=BUTTON_RADIUS,
                                       dynamic_resizing=False)
            q_menu.pack(fill="x", pady=(14, 0))
            ans_entry = password_entry(main, "Your answer (min. 4 characters)", width=SQ_WIDTH)
            ans_entry.pack(fill="x", pady=(8, 0))
            self.questions_widgets.append((q_var, ans_entry, q_menu))

        self.status_label = status_label(main, wrap=SQ_WIDTH)
        self.status_label.pack(fill="x", pady=(10, 0))
        _, save_btn = dialog_buttons(main, "Save questions", self._save_questions, self._on_closing_warning,
                                     cancel_text="Skip" if not self.replacing_existing else "Cancel")
        if self.can_turn_off:
            ctk.CTkButton(save_btn.master, text="Turn off", command=self._turn_off,
                          **{**BTN_DANGER, "width": 96}).pack(side="left")

    def _turn_off(self):
        """Removes the questions and the recovery key after checking the master password."""
        release_grab(self)
        try:
            entered = MasterPasswordPrompt(self, heading="Turn off security questions").get_password()
        finally:
            if self.winfo_exists():     # gone if the vault auto-locked meanwhile
                self.grab_set()
        if not entered or not self.winfo_exists():
            return
        try:
            if not self.db.verify_master_password(entered):
                wait = self.db.lockout_remaining()
                self.status_label.configure(
                    text=f"Too many attempts. Try again in {wait}s." if wait else "Incorrect master password.")
                return
            if not messagebox.askyesno("Turn off security questions?",
                                       "Your questions and the recovery key they protect will be deleted.\n\n"
                                       f"{NO_RECOVERY_WARNING}\n\nTurn off security questions?",
                                       icon="warning", parent=self) or not self.winfo_exists():
                return
            self.db.disable_recovery()
        except Exception as e:
            logging.exception("Failed to turn off security questions.")
            messagebox.showerror("Error", f"Could not turn off security questions:\n{e}", parent=self)
            return
        if not self.winfo_exists():
            return
        release_grab(self)
        self.destroy()
        if hasattr(self.parent_window, '_security_questions_setup_cancelled'):
            self.parent_window._security_questions_setup_cancelled()

    def _save_questions(self):
        questions_data = []
        selected = set()
        self.status_label.configure(text="")
        for q_var, ans_entry, q_menu in self.questions_widgets:
            q_text = q_var.get()
            ans_text = ans_entry.get().strip()
            if q_text == PLACEHOLDER_Q:
                self.status_label.configure(text="Please select a question for every slot.")
                q_menu.focus()
                return
            if not ans_text:
                self.status_label.configure(text="Please provide an answer for every question.")
                ans_entry.focus()
                return
            if len(ans_text) < 4:
                self.status_label.configure(text="Answers must be at least 4 characters.")
                ans_entry.focus()
                return
            if q_text in selected:
                self.status_label.configure(text="Each question can only be used once.")
                q_menu.focus()
                return
            selected.add(q_text)
            questions_data.append({"question_text": q_text, "answer": ans_text})
        try:
            self.db.set_security_questions(questions_data, self.vault_key)
            self.setup_complete = True
            messagebox.showinfo("Saved", "Security questions saved!", parent=self)
            release_grab(self)
            self.destroy()
            if hasattr(self.parent_window, '_security_questions_setup_done'):
                self.parent_window._security_questions_setup_done()
        except Exception as e:
            logging.exception("Failed to save security questions.")
            messagebox.showerror("Error", f"Could not save:\n{e}", parent=self)