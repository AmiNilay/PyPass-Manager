# PyPass Manager

[![CI](https://github.com/AmiNilay/PyPass-Manager/actions/workflows/ci.yml/badge.svg)](https://github.com/AmiNilay/PyPass-Manager/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/AmiNilay/PyPass-Manager)](https://github.com/AmiNilay/PyPass-Manager/releases/latest)

PyPass Manager is a local-first password manager for Windows, written in Python with CustomTkinter.
The vault is a file on your own computer, with no account, server or sync service. It adds breach
checking, lookalike-domain warnings and emergency access through Shamir's Secret Sharing.

**[Website](https://aminilay.github.io/PyPass-official/)** (features, screenshots, FAQ)
&nbsp;|&nbsp; **[Download the latest release](https://github.com/AmiNilay/PyPass-Manager/releases/latest)**

![PyPass Manager dashboard](docs/screenshots/dashboard.png)

## Features

- Encrypted passwords and notes, protected by a master password
- Password and passphrase generator, strength ratings and a security score
- On-demand breach check against Have I Been Pwned
- Offline warnings for website addresses that imitate other sites
- Emergency access: any K of N trusted people can together recover the vault
- Optional security-question recovery
- Auto-lock, clipboard auto-clear, search, favorites and website logos

## Install

Requires 64-bit Windows 10 or 11.

1. Download `PyPass-Manager-Setup-x.y.z.exe` from the
   [Releases page](https://github.com/AmiNilay/PyPass-Manager/releases/latest).
2. Run it. No admin rights are needed.

The installer is not code-signed, so Windows SmartScreen may warn you. Choose **More info**, then
**Run anyway**. A portable `.zip` is also published with releases.

Your vault is stored in `%USERPROFILE%\.pypass_manager` and is kept when you upgrade or uninstall.

## Run from source

Requires Python 3.11 or newer (CI uses 3.11). Developed and tested on Windows.

```bash
git clone https://github.com/AmiNilay/PyPass-Manager.git
cd PyPass-Manager
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

A source run uses the same vault folder as the installed app.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q tests
```

Network calls to Have I Been Pwned are mocked. Set `PYPASS_NETWORK_TESTS=1` to also run the live test.

To build the installer or publish a release, see [docs/BUILDING.md](docs/BUILDING.md).

## Security

A random vault key encrypts passwords and notes with Fernet (AES-128-CBC and HMAC-SHA256). That key
is stored only in encrypted form: under a key derived from your master password (PBKDF2-SHA256,
480,000 iterations) and, if you enable them, under your security answers and your emergency shares.

Know the limits before you rely on it:

- Service names, usernames, URLs and security-question texts are **not** encrypted.
- The lockout on wrong guesses does not stop someone who has copied the vault file from guessing
  offline, so the strength of your master password (and of any security answers) matters.
- It cannot protect you from malware or anyone else controlling your Windows session.
- Without security questions or emergency access, a forgotten master password cannot be recovered.
- Website logos are on by default and send domain names to those sites and to Google.

Details are in [docs/SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md).

## Project layout

```
main.py              entry point
app/core/            encryption, database, breach check, phishing guard, Shamir sharing, favicons
app/ui/              CustomTkinter windows and dialogs
config/settings.py   version, paths, timeouts and other settings
assets/              icons and color theme
tests/               pytest suite
installer/           Inno Setup script
docs/                security and build notes, screenshots
.github/workflows/   CI and release automation
```

## Roadmap

- Import and export (Chrome, Bitwarden, 1Password CSV) and encrypted backups
- TOTP (2FA) codes
- Argon2id key derivation
- Windows Hello unlock

## License

PyPass Manager is released under the [MIT License](LICENSE). The bundled word list and
common-password list come from third parties and keep their own terms, credited in
`app/core/wordlist.py` and `app/core/common_passwords.py`.
