# Security design

How PyPass Manager protects a vault, what it sends over the network and where its protection ends.
This is a design description, not a vulnerability-reporting policy. The code has not been
independently audited.

## What is stored

Everything lives in `%USERPROFILE%\.pypass_manager`:

| Item | Contents |
|---|---|
| `passwords.db` | SQLite database: items, wrapped keys, password hash, settings |
| `favicons/` | Cached website logos, named by a hash of the domain |
| `app.log` | Application log |

Inside the database:

- **Encrypted:** passwords and notes.
- **Not encrypted:** service names, usernames, URLs, timestamps, favorite flags and the text of your
  security questions. Anyone who can read the file learns which sites you have accounts on.

## Keys

```
master password  ──PBKDF2──► key-encryption key ──unwraps──┐
security answers ──PBKDF2──► recovery key ────────unwraps──┼──► vault key ──Fernet──► passwords, notes
K-of-N shares    ──PBKDF2──► emergency key ───────unwraps──┘
```

- One random **vault key** encrypts all passwords and notes with Fernet (AES-128-CBC and HMAC-SHA256).
- The vault key is stored only in wrapped (encrypted) form, up to three times: under the master
  password always, and under security answers and emergency access only if you set them up.
- Wrapping keys are derived with PBKDF2-SHA256, 480,000 iterations and a random salt.
- The master password is also checked against a separate salted PBKDF2-SHA256 hash
  (600,000 iterations).
- Changing or recovering the master password re-wraps the vault key. Items are not re-encrypted.
- Vaults from older versions are moved to this scheme on their first successful unlock.

## Master password and lockout

New master passwords need at least 12 characters, and common or predictable ones are rejected.
Older, shorter passwords still unlock.

Wrong master passwords, security answers and emergency shares count toward one lockout. The fifth
failure locks attempts for 30 seconds, and each further failure doubles the wait, up to 15 minutes.
The count survives restarts.

## Recovery

Both methods must be set up while you can still unlock the vault. With neither, a forgotten master
password cannot be recovered.

### Security questions (optional)

- You choose three questions. Answers must be at least 4 characters.
- Capitalization and extra spaces are ignored.
- All answers are checked together by trying to unwrap the vault key. No hash of any answer is
  stored, so answers cannot be tested one at a time.
- Answers that others can guess or look up weaken the whole vault. Made-up answers are safer.
- You can replace the questions, or turn them off with your master password.
- A vault created before recovery keys existed, with questions that have not been saved again, can
  only be erased and recreated through this route, not recovered.

### Emergency access

- You choose 2 to 10 trustees and a threshold of at least 2.
- The app splits a random 32-byte secret into shares with Shamir's Secret Sharing over GF(256).
  Fewer shares than the threshold reveal nothing about the secret.
- Each share is shown as text with a QR code. **Save kit** writes a text file, plus a PNG of the QR
  code. These files are not encrypted, so move them to paper or removable media and delete local
  copies.
- The app does not store the shares. Creating a new kit, or disabling emergency access, stops the
  old shares working with the current vault.
- To recover, choose **Use emergency kit** on the login screen and set a new master password.

## Protections in the running app

- **Auto-lock** after 5 minutes without activity in the app. The window is hidden, open dialogs are
  closed and the app drops its references to the vault key and decrypted data.
- **Clipboard auto-clear** 15 seconds after copying, and on lock or exit for copied vault items. It
  clears only if the clipboard still holds what the app copied.
- **Viewing a password** asks for the master password again, and the view closes after 15 seconds.
- **Generator:** 8 to 64 characters on the slider, character options and an option to avoid ambiguous
  characters, or passphrases from the 7,776-word EFF large wordlist. Randomness comes from `secrets`.
- **Security score:** the share of items that are strong, unique and changed within the last 180
  days, and not flagged as breached or as a high-severity lookalike.

### Phishing lookalike guard

Works offline on saved website addresses. It compares them with a built-in list of well-known sites
and the other sites in your vault, and looks for:

- lookalike characters (`paypa1.com`, `rnicrosoft.com`, `faceb00k.com`)
- Unicode homographs (a Cyrillic letter inside `paypal.com`)
- typosquats (`gooogle.com`)
- a brand name in a subdomain (`paypal.secure-login.com`)
- combosquats (`paypal-verify.com`, `netflix-billing.net`)
- swapped domain endings (`paypal.co`)

It is a heuristic. It can miss imitations and can flag legitimate sites.

## Network use

The app makes two kinds of request, both over HTTPS.

### Breach check

Runs only when you start it. For each password, the first 5 characters of its SHA-1 hash are sent to
the [Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords). The service returns
matching hash suffixes and the comparison happens on your computer. Padded responses are requested.
The password and its full hash are not sent.

### Website logos

On by default, and requested automatically when items are shown. The domain comes from the saved URL
or, without one, is guessed from the service name (for example, "Amazon" becomes `amazon.com`). The
app asks the site itself for its icon, and falls back to Google's favicon service, so both can see the
domain and your IP address. IP addresses and local host names are not looked up. No usernames,
passwords or notes are sent.

There is no in-app switch. To turn logos off, set `FETCH_FAVICONS = False` in `config/settings.py`
and run or [build](BUILDING.md) the app from source.

Clicking a service name opens its saved address in your web browser.

## Limits

- **Offline guessing.** A copy of `passwords.db` can be attacked without the app, so the lockout does
  not apply. Security depends on the strength of the master password and of any security answers.
- **A compromised computer.** Malware, keyloggers or another person using your Windows session can
  read data while the vault is unlocked. An unlocked vault allows copying and editing items without
  asking for the master password again.
- **Memory.** Python cannot guarantee that dropped secrets are overwritten in memory.
- **Clipboard.** Other programs, including Windows clipboard history or cloud clipboard if enabled,
  may keep a copy of what you paste.
- **The vault key never changes.** Changing the master password or making a new emergency kit does
  not rotate it. An older copy of `passwords.db` still opens with the old password, answers or shares,
  and the vault key recovered from it also decrypts later items. Existing emergency shares keep
  working after a master password change.
- **No backups.** The app has no backup or export feature. Deleting or losing the vault folder loses
  the data.
- **Unsigned installer.** Windows cannot verify the publisher of release builds.
