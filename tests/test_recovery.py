"""Security-question recovery: storage, migration, attempt limits, legacy vaults, opting out."""

import base64
import sqlite3
from contextlib import closing

import pytest

from app.core.database import PasswordDatabase
from app.core.encryption import derive_key, generate_salt, wrap_key
from tests.conftest import QUESTIONS

MASTER = "plum-otter-cello"
ANSWERS = [q["answer"] for q in QUESTIONS]


@pytest.fixture
def vault(db):
    key = db.create_vault(MASTER)
    db.set_security_questions(QUESTIONS, key)
    return db, key


def _rows(db):
    with closing(sqlite3.connect(db.db_path)) as conn:
        return conn.execute(
            "SELECT id, question_text, hashed_answer, salt FROM security_questions ORDER BY id"
        ).fetchall()


def _add_old_hashes(db, answers=ANSWERS, normalize=True):
    """Stores the per-answer hashes older versions wrote. Returns the stored strings."""
    stored = []
    with closing(sqlite3.connect(db.db_path)) as conn:
        for i, answer in enumerate(answers):
            salt = generate_salt()
            text = db._normalize_answer(answer) if normalize else answer
            row = (db._hash_password(text, salt), base64.b64encode(salt).decode())
            conn.execute(
                "INSERT INTO security_questions (question_text, hashed_answer, salt) VALUES (?, ?, ?)",
                (f"Q{i}", *row),
            )
            stored += row
        conn.commit()
    return stored


def _file_bytes(db):
    with open(db.db_path, "rb") as f:
        return f.read()


@pytest.fixture
def old_vault(db):
    """A v2.0.0 vault: recovery key plus per-answer hashes, with earlier hashes in free pages."""
    key = db.create_vault(MASTER)
    stale = _add_old_hashes(db)
    with closing(sqlite3.connect(db.db_path)) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("DELETE FROM security_questions")
        conn.commit()
    stored = _add_old_hashes(db)
    salt = generate_salt()
    db.set_setting("recovery_salt", base64.b64encode(salt).decode())
    # Built here from first principles, so a change to the wrapping format would fail.
    db.set_setting("vault_key_recovery", wrap_key(key, derive_key("answer 0\x1fanswer 1\x1fanswer 2", salt)))
    return db, key, stored, stale


# --- storage and migration ---

def test_no_verifier_stored_after_setup(vault):
    db, _ = vault
    rows = _rows(db)
    assert [r[1] for r in rows] == ["Q0", "Q1", "Q2"]
    assert all(r[2:] == ("", "") for r in rows)


def test_migration_erases_hashes_and_recovery_still_works(old_vault):
    db, key, stored, stale = old_vault
    before = _file_bytes(db)
    assert all(s.encode() in before for s in stored)
    ids = [r[:2] for r in _rows(db)]

    reopened = PasswordDatabase(db.db_path)
    after = _file_bytes(db)
    assert not [s for s in stored + stale if s.encode() in after]
    assert [r[:2] for r in _rows(db)] == ids
    assert all(r[2:] == ("", "") for r in _rows(db))
    assert reopened.recover_vault_key(ANSWERS) == key
    assert reopened.unlock_vault(MASTER) == key


def test_migration_runs_once(old_vault, monkeypatch):
    db = old_vault[0]
    PasswordDatabase(db.db_path)
    calls = []
    monkeypatch.setattr(PasswordDatabase, "_vacuum", lambda self: calls.append(1) or True)
    PasswordDatabase(db.db_path)
    assert not calls


def test_failed_vacuum_does_not_block_opening_and_is_retried(old_vault, monkeypatch):
    db, key, stored, stale = old_vault
    with monkeypatch.context() as m:
        m.setattr(PasswordDatabase, "_vacuum", lambda self: False)
        assert PasswordDatabase(db.db_path).unlock_vault(MASTER) == key
    PasswordDatabase(db.db_path)
    assert not [s for s in stored + stale if s.encode() in _file_bytes(db)]


def test_replacing_questions_is_atomic(vault):
    db, key = vault
    with closing(sqlite3.connect(db.db_path)) as conn:
        conn.execute(
            "CREATE TRIGGER fail BEFORE INSERT ON security_questions WHEN NEW.question_text = 'bad' "
            "BEGIN SELECT RAISE(ABORT, 'boom'); END"
        )
        conn.commit()
    new = [{"question_text": t, "answer": "other"} for t in ("N0", "N1", "bad")]
    with pytest.raises(sqlite3.Error):
        db.set_security_questions(new, key)
    assert [q["question_text"] for q in db.get_security_questions()] == ["Q0", "Q1", "Q2"]
    assert db.recover_vault_key(ANSWERS) == key


def test_setup_rejects_empty_and_duplicate_items(vault):
    db, key = vault
    for bad in ([], [{"question_text": "Q", "answer": "  "}], [QUESTIONS[0], QUESTIONS[0]]):
        with pytest.raises(ValueError):
            db.set_security_questions(bad, key)
    assert db.recover_vault_key(ANSWERS) == key


# --- attempts ---

def test_one_failure_per_wrong_submission_and_cleared_on_success(vault):
    db, key = vault
    assert db.recover_vault_key(["x", "y", "z"]) is None
    assert db.get_setting("failed_attempts") == "1"
    assert db.recover_vault_key([ANSWERS[0], ANSWERS[1], "z"]) is None
    assert db.get_setting("failed_attempts") == "2"
    assert db.recover_vault_key(ANSWERS) == key
    assert db.get_setting("failed_attempts") is None


def test_incomplete_submission_is_not_an_attempt(vault):
    db, _ = vault
    assert db.recover_vault_key([ANSWERS[0], "  ", ANSWERS[2]]) is None
    assert db.recover_vault_key(ANSWERS[:2]) is None
    assert db.get_setting("failed_attempts") is None


def test_lockout_enforced_in_database(vault):
    db, key = vault
    for _ in range(PasswordDatabase.FREE_ATTEMPTS):
        db.recover_vault_key(["x", "y", "z"])
    assert db.lockout_remaining() > 0
    # Right answers and the right master password are refused, and nothing more is counted.
    assert PasswordDatabase(db.db_path).recover_vault_key(ANSWERS) is None
    assert db.unlock_vault(MASTER) is None
    assert db.get_setting("failed_attempts") == str(PasswordDatabase.FREE_ATTEMPTS)
    db.set_setting("lockout_until", "0")
    assert db.recover_vault_key(ANSWERS) == key


# --- vaults with questions but no recovery key ---

@pytest.mark.parametrize("normalize", [True, False])
def test_legacy_vault_answers_only_allow_erase(db, normalize):
    db.create_vault(MASTER)
    _add_old_hashes(db, normalize=normalize)
    db = PasswordDatabase(db.db_path)
    assert db.recovery_method() == "erase"
    assert db.recover_vault_key(ANSWERS) is None
    assert db.get_setting("failed_attempts") is None

    assert not db.verify_legacy_answers([ANSWERS[0], "wrong", "wrong"])
    assert db.get_setting("failed_attempts") == "1"
    assert not db.verify_legacy_answers([ANSWERS[0], "", ANSWERS[2]])
    assert db.get_setting("failed_attempts") == "1"
    assert db.verify_legacy_answers(ANSWERS)
    assert db.get_setting("failed_attempts") is None

    for _ in range(PasswordDatabase.FREE_ATTEMPTS):
        db.verify_legacy_answers(["x", "y", "z"])
    assert not db.verify_legacy_answers(ANSWERS)


def test_legacy_hashes_erased_once_questions_are_set_again(db):
    key = db.create_vault(MASTER)
    stored = _add_old_hashes(db)
    db.set_security_questions(QUESTIONS, key)
    assert not [s for s in stored if s.encode() in _file_bytes(db)]
    assert db.recovery_method() == "recover"
    assert db.recover_vault_key(ANSWERS) == key


def test_legacy_check_refused_without_hashes_or_with_recovery_key(vault):
    db, _ = vault
    assert not db.verify_legacy_answers(ANSWERS)
    with db._get_connection() as conn:
        conn.execute("DELETE FROM settings WHERE key = 'vault_key_recovery'")
    assert db.recovery_method() is None
    assert not db.verify_legacy_answers(ANSWERS)


def test_rejected_password_never_wipes(vault):
    db, key = vault
    db.add_credential("s", "u", b"\x01")
    with pytest.raises(ValueError):
        db.wipe_and_create_vault("P@ssw0rd1234")
    assert len(db.get_all_credentials()) == 1
    assert db.unlock_vault(MASTER) == key
    new_key = db.wipe_and_create_vault("fresh-otter-cello")
    assert not db.get_all_credentials()
    assert db.unlock_vault("fresh-otter-cello") == new_key


# --- opting out ---

def test_disable_recovery(vault):
    db, key = vault
    wrapped = db.get_setting("vault_key_recovery")
    db.disable_recovery()
    assert db.recovery_method() is None
    assert not db.get_security_questions()
    assert db.recover_vault_key(ANSWERS) is None
    assert wrapped.encode() not in _file_bytes(db)
    assert not PasswordDatabase(db.db_path).should_offer_recovery()
    assert db.unlock_vault(MASTER) == key

    db.set_security_questions(QUESTIONS, key)
    assert db.recover_vault_key(ANSWERS) == key


def test_declining_stops_the_offer(db):
    db.create_vault(MASTER)
    assert db.should_offer_recovery()
    db.decline_recovery()
    assert not PasswordDatabase(db.db_path).should_offer_recovery()
