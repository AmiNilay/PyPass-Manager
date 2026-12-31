"""Password strength estimation and master-password rules."""

import math
import re
import string
from typing import Optional, Tuple

from app.core.common_passwords import COMMON_PASSWORDS
from app.core.wordlist import LEGACY_WORDLIST, WORDLIST
from config import settings

# (score, label, color) by score.
_LEVELS = (
    (0, "Very Weak", "#d9534f"),    # red
    (1, "Weak", "#f0ad4e"),         # orange
    (2, "Moderate", "#f0ad4e"),     # orange
    (3, "Strong", "#5bc0de"),       # blue
    (4, "Very Strong", "#5cb85c"),  # green
)
_EMPTY = (0, "Empty", "#868e96")  # grey

# Minimum bits for scores 1-4: 3 EFF words are Weak, 4 Moderate, 5 Strong, 6 Very Strong.
_PASSPHRASE_BITS = (30, 50, 64, 77)

_WORDS = frozenset(WORDLIST)
_LEGACY_WORDS = frozenset(LEGACY_WORDLIST)
_MAX_WORD_LENGTH = max(map(len, _WORDS | _LEGACY_WORDS))

# Not in the leaked list, but obvious for this app or widely published.
_EXTRA_COMMON = frozenset((
    "administrator", "changeme", "correcthorsebatterystaple", "login", "masterpassword",
    "mypassword", "passphrase", "passwordmanager", "pypass", "pypassmanager",
))

_ROWS = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789" * 3,
    "qwertyuiopasdfghjklzxcvbnm",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
    "1q2w3e4r5t6y7u8i9o0p",
    "!@#$%^&*()",
)
_SEQUENCES = _ROWS + tuple(row[::-1] for row in _ROWS)

_LEET = (
    str.maketrans("0134578@$!", "oieastbasi"),
    str.maketrans("0134578@$!", "oleastbasl"),
)
# A common word plus more unpredictable extra characters than this is not called common.
_MAX_AFFIX = 8


def _collapse_sequences(text: str) -> str:
    """Shortens every run of 3+ repeated, consecutive or keyboard-adjacent characters to one."""
    out = []
    i = 0
    while i < len(text):
        end = i + 1
        while end < len(text) and (
            text[end] == text[i] == text[end - 1] or any(text[i:end + 1] in s for s in _SEQUENCES)
        ):
            end += 1
        out.append(text[i])
        i = end if end - i >= 3 else i + 1
    return "".join(out)


def _in_common_list(text: str) -> bool:
    for candidate in (text, *(text.translate(table) for table in _LEET)):
        compact = re.sub(r"[\W_]", "", candidate)
        if candidate in COMMON_PASSWORDS or compact in COMMON_PASSWORDS or compact in _EXTRA_COMMON:
            return True
    return False


def is_common_password(password: str) -> bool:
    """True for well-known passwords and simple variations of them.

    Ignores case, separators, common letter substitutions and leading/trailing digits
    and symbols; also catches repeated units and plain sequences such as 123456789012.
    """
    text = password.lower().strip()
    if not text or _in_common_list(text):
        return True

    period = next((p for p in range(1, len(text) // 2 + 1) if text[p:] == text[:-p]), None)
    if period is not None:
        return period < 8 or is_common_password(text[:period])

    collapsed = _collapse_sequences(text)
    if len(collapsed) < min(5, len(text)):
        return True

    lead, core, trail = re.fullmatch(r"([\W\d_]*)(.*?)([\W\d_]*)", text, re.S).groups()
    for candidate, affix in ((lead + core, (trail,)), (core, (lead, trail))):
        if sum(len(_collapse_sequences(a)) for a in affix) <= _MAX_AFFIX and _in_common_list(candidate):
            return True

    # One common word used more than once, e.g. Password1-Password2.
    words = set(re.findall(r"[^\W\d_]+", text))
    others = "".join(re.findall(r"[\W\d_]+", text))
    return (len(words) == 1 and len(_collapse_sequences(others)) <= _MAX_AFFIX
            and _in_common_list(words.pop()))


def master_password_problem(password: str) -> Optional[str]:
    """Why ``password`` can't be used as a new master password, or None if it is acceptable."""
    if len(password or "") < settings.MIN_MASTER_PASSWORD_LENGTH:
        return f"Use at least {settings.MIN_MASTER_PASSWORD_LENGTH} characters."
    if is_common_password(password):
        return "This password is too common or predictable. Try a passphrase of 5 or more random words."
    return None


def _addition_bits(password: str, words: set) -> float:
    """Credit for what a generated passphrase (one separator, at most one digit) never has."""
    rest = password.lower()
    for word in sorted(words, key=len, reverse=True):   # some words contain a hyphen
        rest = rest.replace(word, "")
    digits = _collapse_sequences("".join(re.findall(r"\d", rest)))     # 123 counts as one
    symbols = set(re.findall(r"\D", rest))
    bits = max(len(digits) - 1, 0) * math.log2(10)
    if len(symbols) > 1:    # mixed separators, or a symbol besides the separator
        bits += len(symbols) * math.log2(len(string.punctuation))
    return bits


def _passphrase_bits(password: str) -> Optional[float]:
    """Entropy of a word-list passphrase as the generator makes them, or None if it isn't one."""
    tokens = re.findall(r"[a-z]+", password.lower())
    others = len(password) - sum(map(len, tokens))
    # Separators plus a few extra characters; more than that is not a plain passphrase.
    if not tokens or others > len(tokens) + 2 or max(map(len, tokens)) > _MAX_WORD_LENGTH:
        return None

    words = []
    i = 0
    while i < len(tokens):
        pair = "-".join(tokens[i:i + 2])
        if len(tokens) > i + 1 and pair in _WORDS:  # the list has a few hyphenated words
            words.append(pair)
            i += 2
        elif tokens[i] in _WORDS or tokens[i] in _LEGACY_WORDS:
            words.append(tokens[i])
            i += 1
        else:
            return None
    unique = set(words)
    pool = LEGACY_WORDLIST if unique <= _LEGACY_WORDS else WORDLIST
    return len(unique) * math.log2(len(pool)) + _addition_bits(password, unique)


def check_password_strength(password: str) -> Tuple[int, str, str]:
    """Rates a password by length and character variety, or a passphrase by its word count
    plus any digits and symbols the generator wouldn't have added.

    Common passwords and simple variations of them are never better than Weak.

    Returns:
        (score, text, color): score is 0 (Very Weak) to 4 (Very Strong), text is
        its label ("Empty" for an empty password) and color a suggested hex color.
    """
    if not password:
        return _EMPTY

    bits = _passphrase_bits(password)
    if bits is not None:
        score = sum(bits >= n for n in _PASSPHRASE_BITS)
    else:
        points = sum(len(password) >= n for n in (8, 12, 16))
        variety = sum(
            bool(re.search(pattern, password))
            for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z0-9]")
        )
        points += sum(variety >= n for n in (2, 3, 4))
        score = max(0, min(points, 5) - 1)
    if score > 1 and is_common_password(password):
        score = 1
    return _LEVELS[score]
