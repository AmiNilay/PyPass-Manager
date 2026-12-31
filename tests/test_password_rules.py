"""Word list, passphrase ratings and master-password rules."""

import base64

import pytest

from app.core.encryption import decrypt_data, encrypt_data, generate_salt, generate_vault_key, wrap_key, derive_key
from app.core.password_utils import check_password_strength, is_common_password, master_password_problem
from app.core.wordlist import LEGACY_WORDLIST, WORDLIST
from app.ui import password_generator as pg
from config import settings

# --- word list ---

def test_wordlist_is_the_full_eff_list():
    assert len(WORDLIST) == len(set(WORDLIST)) == 7776
    assert (WORDLIST[0], WORDLIST[-1]) == ("abacus", "zoom")
    assert pg.WORDLIST is WORDLIST


# --- passphrase ratings ---

EFF_WORDS = [w for w in WORDLIST if w not in LEGACY_WORDLIST]


@pytest.mark.parametrize("count, text", [
    (1, "Very Weak"), (2, "Very Weak"), (3, "Weak"), (4, "Moderate"),
    (5, "Strong"), (6, "Very Strong"), (8, "Very Strong"),
])
def test_passphrase_rated_by_word_count(count, text):
    words = EFF_WORDS[100:100 + count * 500:500]
    for phrase in ("-".join(words), "-".join(w.capitalize() for w in words),
                   "-".join(w.capitalize() for w in words) + "7"):
        assert check_password_strength(phrase)[1] == text, phrase


@pytest.mark.parametrize("count, score", [(3, 0), (5, 1), (6, 1), (8, 2)])
def test_old_list_passphrases_are_not_overrated(count, score):
    phrase = "-".join(w.capitalize() for w in LEGACY_WORDLIST[::25][:count]) + "4"
    assert check_password_strength(phrase)[0] == score


def test_passphrase_with_hyphenated_and_repeated_words():
    assert check_password_strength("Yo-yo-T-shirt3-Drop-down")[1] == "Weak"  # 3 words
    assert check_password_strength("-".join(["Abdominal", "Zoology"] * 4))[0] <= 1


def test_generated_passphrases_are_recognised():
    for _ in range(50):
        assert check_password_strength(pg.generate_passphrase(3))[0] <= 1
        assert check_password_strength(pg.generate_passphrase(8))[0] >= 3


@pytest.mark.parametrize("password", [
    "Harbor?Willow38-Moss", "Harbor_Willow-Moss42", "Harbor-Willow!Moss72", "Harbor?Willow-Moss5!",
])
def test_additions_to_a_passphrase_are_credited(password):
    assert check_password_strength(password)[1] == "Moderate"


@pytest.mark.parametrize("password", [
    "Harbor-Willow3-Moss", "Harbor Willow3 Moss", "harbor.willow.moss", "Harbor--Willow3--Moss",
    "Yo-yo T-shirt3 Drop-down", "Harbor-Willow123-Moss", "Harbor?Willow-Moss",
])
def test_generator_format_and_trivial_additions_stay_weak(password):
    assert check_password_strength(password)[1] == "Weak"


@pytest.mark.parametrize("separator", ["-", " ", ".", "_"])
def test_generated_three_word_passphrases_stay_weak(separator):
    for _ in range(100):
        phrase = pg.generate_passphrase(3, separator=separator)
        assert check_password_strength(phrase)[0] <= 1, phrase


# --- common passwords ---

@pytest.mark.parametrize("password", [
    "password", "P@ssw0rd", "P@ssw0rd1234", "Password2024!!", "123456789012", "210987654321",
    "aaaaaaaaaaaa", "abcabcabcabc", "PasswordPassword", "Password1-Password2", "qwertyuiop12",
    "1qaz2wsx3edc", "abcdefgh1234", "p-a-s-s-w-o-r-d", "!!Welcome2024", "L3tm31n12345",
    "correct horse battery staple", "PyPass-Manager1", "            ",
])
def test_common_passwords_rejected(db, password):
    assert is_common_password(password)
    assert check_password_strength(password)[0] <= 1
    padded = password if len(password) >= settings.MIN_MASTER_PASSWORD_LENGTH else password + "1234"
    with pytest.raises(ValueError, match="too common"):
        db.create_vault(padded)
    assert not db.is_master_password_set()


@pytest.mark.parametrize("password", [
    "plum-otter-cello", "correct horse battery", "the quick brown fox jumps", "Tr7!vq9Lm#2x",
    "my dog ate 3 sandwiches", "ünïcödé pässphräse öne",
])
def test_good_passwords_accepted(password):
    assert master_password_problem(password) is None


def test_generated_values_are_not_common():
    for _ in range(200):
        assert not is_common_password(pg.generate_strong_password(12))
        assert not is_common_password(pg.generate_passphrase(5))


# --- old, short master passwords ---

def test_old_short_master_password_unlocks_but_cannot_be_set(db):
    old = "short8ch"
    key = generate_vault_key()
    salt, kek_salt = generate_salt(), generate_salt()
    db.set_setting("master_salt", base64.b64encode(salt).decode())
    db.set_setting("master_hash", db._hash_password(old, salt))
    db.set_setting("kek_salt", base64.b64encode(kek_salt).decode())
    db.set_setting("vault_key_master", wrap_key(key, derive_key(old, kek_salt)))
    db.add_credential("s", "u", encrypt_data("kept", key))

    assert db.unlock_vault(old) == key
    assert decrypt_data(db.get_all_credentials()[0]["encrypted_password"], key) == "kept"
    for bad in (old, "elevenchars", "P@ssw0rd1234"):
        with pytest.raises(ValueError):
            db.change_master_password(key, bad)
    assert db.unlock_vault(old) == key
