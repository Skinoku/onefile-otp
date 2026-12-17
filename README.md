# onefile-otp

An encrypted authenticator for the terminal: it generates the same 2FA codes as Google
Authenticator, from a single Python file with no dependencies.

```
 OTP Generator   3 accounts
────────────────────────────────────────────────────────────────────────
› GitHub:me                                      123 456  ━━━━━···  20s
  Example:alice@example.com                      992 522  ━━━━━···  20s
  Bank:joe                                       --- ---  counter
────────────────────────────────────────────────────────────────────────
 Copied the code for GitHub:me
 Enter/click copy  / filter  a add  i import  r rename  d delete  ...
```

- Time-based (TOTP) and counter-based (HOTP) codes
- Imports Google Authenticator export QR codes from PNG and JPEG images, including photos
- Interactive interface, plus a command that prints only the code, for scripts
- Vault encrypted with your password; no network access

**Contents:** [Install](#install) · [Quick start](#quick-start) ·
[Where the vault is saved](#where-the-vault-is-saved) ·
[Interactive interface](#interactive-interface) · [Commands](#commands) ·
[Importing from Google Authenticator](#importing-from-google-authenticator) ·
[How it works](#how-it-works) · [Security limits](#security-limits) ·
[Troubleshooting](#troubleshooting) · [Tests](#tests) · [License](#license)

## Install

You need Python 3.8 or newer. Download `otp.py` from the
[latest release](https://github.com/Skinoku/onefile-otp/releases/latest) and run it:

```
python3 otp.py
```

On Windows use `py otp.py`. To call it as `otp` on Linux or macOS, copy it to a folder in your
`PATH`:

```
install -m 755 otp.py ~/.local/bin/otp
```

The program is developed and tested on Linux. It contains support for Windows and macOS, but that
has not been tested yet; reports are welcome.

## Quick start

```
python3 otp.py import export.png     # import Google Authenticator QR codes
python3 otp.py add GitHub:me         # or add a text key, typed at a hidden prompt
python3 otp.py                       # browse and copy codes
python3 otp.py code github           # or print one code
```

The first start, `add` or `import` asks you to choose a password (at least 8 characters) and
creates the vault. **The password cannot be recovered**, so keep your old authenticator until you
have checked that both show the same codes.

## Where the vault is saved

All accounts are in one encrypted file:

| System | Default location |
|---|---|
| Linux, macOS | `~/.config/otp-generator/vault.json` |
| Linux, macOS with `XDG_CONFIG_HOME` set | `$XDG_CONFIG_HOME/otp-generator/vault.json` |
| Windows | `%APPDATA%\otp-generator\vault.json` |

To use another place, set the `OTP_VAULT` environment variable or pass `--vault` before the
command; `--vault` wins over `OTP_VAULT`:

```
python3 otp.py --vault /media/usb/vault.json code github
```

`python3 otp.py --help` shows the location in use. An empty `vault.json.lock` file appears beside
the vault; it only stops two running copies from overwriting each other.

- **Back up:** copy `vault.json`. It stays encrypted.
- **Move to another computer:** copy `vault.json` to the same location there.
- **Uninstall:** delete `otp.py` and the `otp-generator` folder. This deletes your accounts, so
  first make sure you can still sign in to them.

## Interactive interface

Run `python3 otp.py` without a command.

| Key | Action |
|---|---|
| Up / Down, `j` / `k`, wheel | Select an account |
| Page Up / Page Down, Home / End | Move faster |
| Enter, `c`, or click | Copy the code |
| `/` | Filter by name; Esc clears the filter |
| `a` | Add a key or an `otpauth://` URI |
| `i` | Import a QR code image |
| `r` / `d` | Rename / delete |
| `h` | Hide or show the codes |
| `l` | Lock |
| `q`, Ctrl-C | Quit |

It locks by itself after 2 idle minutes. Change that with `--lock-after SECONDS` (0 = never).

**Counter-based accounts** show dashes until you ask for a code, because each code works only once.
Enter generates and copies the next one. With the mouse, the first click selects and the second
generates.

**Mouse:** to select text as usual, hold Shift while dragging (Option or Fn in some macOS
terminals). The mouse is not supported on Windows; use the keyboard there.

**Clipboard:** Windows and macOS have the needed tool. On Linux, install `wl-clipboard` (Wayland) or
`xclip` / `xsel` (X11). Without them the program asks the terminal to copy, which only some
terminals allow.

## Commands

| Command | Action |
|---|---|
| `code NAME` | Print only the current code |
| `list` | List the account names |
| `add [ISSUER:ACCOUNT]` | Add a key or an `otpauth://` URI |
| `import FILE...` | Import images, or text files containing `otpauth` URIs; `-` reads stdin |
| `rename NAME ISSUER:ACCOUNT` | Rename an account |
| `remove NAME` | Delete an account, after confirmation (`--yes` skips it) |
| `passwd` | Change the password |

`NAME` can be any part of an account name, as long as it matches only one account.

`add` also accepts `--digits`, `--period`, `--algorithm`, `--hotp` and `--counter` for keys with
unusual settings. Most services use the defaults: 6 digits, 30 seconds, SHA1.

### In scripts

Only the code goes to standard output. Prompts and messages go elsewhere, so this works and still
asks for the password on the terminal:

```
code=$(python3 otp.py code github)
```

`--password-stdin`, placed before the command, reads the password from the first line of standard
input instead:

```
pass show otp | python3 otp.py --password-stdin code github
```

Keys and passwords cannot be given as arguments, because they would end up in the shell history and
in the list of running processes. The exit status is 0 on success and 1 on an error.

## Importing from Google Authenticator

1. On the phone, open *Transfer accounts > Export accounts* and select the accounts.
2. Save each QR code as an image. If the phone blocks screenshots, photograph its screen with
   another device: sharp, fairly straight-on, with the code filling much of the picture.
3. Import all the images together, because large exports are split over several codes:
   `python3 otp.py import part1.jpg part2.jpg`
4. Check that the codes match those on the phone.
5. **Delete the images**, also from the trash, cloud backups and chats. They contain every secret
   unencrypted.

You are warned if part of an export is missing. Accounts already in the vault are skipped. The QR
code a website shows when you turn on 2FA can be imported in the same way.

PNG and JPEG are built in. Convert other formats first, or install Pillow, which is then used for
the formats it supports.

## How it works

### Codes

A website and your authenticator share a secret key. For a time-based code (RFC 6238) the program
divides the current time into 30-second steps, computes an HMAC of the step number with the key, and
shortens the result to 6 digits. The website does the same and compares. Counter-based codes
(RFC 4226) use a stored counter instead of the time; the new counter is saved before the code is
shown.

### Vault

```
password ── scrypt + random salt ──> 256-bit key ──┐
accounts ── JSON ──> ChaCha20-Poly1305 encryption <┴── new random nonce
                                │
                                └──> vault.json
```

`vault.json` is a readable JSON envelope around encrypted contents:

| Field | Meaning |
|---|---|
| `format`, `version` | Identify the file type |
| `kdf` | How the key is derived: algorithm, cost settings and salt |
| `cipher`, `nonce` | Encryption method and the random value used for this save |
| `ciphertext` | The encrypted accounts and a 16-byte authentication tag |

- **Password:** scrypt uses 128 MiB of memory for each guess (n=2^17, r=8, p=1), which makes
  guessing slow and expensive. If Python lacks scrypt, new vaults use PBKDF2-HMAC-SHA256 with
  1,000,000 iterations. Neither the password nor the key is ever stored.
- **Encryption:** ChaCha20-Poly1305 (RFC 8439) hides the secrets and the account names. A wrong
  password or a modified file is detected and refused.
- **Unlocking:** each command asks for the password. The interactive interface asks once and keeps
  the accounts in memory until it locks or closes.
- **Saving:** the new vault is written to a temporary file that then replaces the old one, so a
  crash cannot leave it half-written. On Linux and macOS only your user can read it.

### QR codes

The program decodes the image, finds the three corner squares of each QR code, corrects rotation and
perspective, reads the modules, and repairs damage with Reed-Solomon error correction. The result is
an `otpauth://` URI with one account, or an `otpauth-migration://` URI with Google's list of
accounts. Control characters are removed from the names, so a malicious QR code cannot send commands
to your terminal.

## Security limits

- The vault is only as strong as its password. Use a long passphrase.
- The cipher is written in pure Python because the standard library has none. It matches the RFC
  test vector, and was compared with the `cryptography` package during development, but it has not
  been independently audited. It is not hardened against side-channel attacks by other programs on
  the same machine.
- Malware running as your user can record the password or read memory. Python cannot reliably erase
  secrets from memory, and they may reach swap or a hibernation file; use disk encryption.
- After `passwd`, old copies of the vault still open with the old password.
- Other programs and clipboard history can see copied codes.
- Keeping passwords and 2FA codes on the same computer weakens the second factor.

## Troubleshooting

| Problem | What to do |
|---|---|
| A website rejects the codes | Synchronise the system clock; time-based codes depend on it |
| No readable QR code found | Crop closer to the code, or retake the photo sharp and straight-on. Another decoder may also help: `zbarimg -q --raw photo.jpg \| python3 otp.py import -` |
| Pasting gives nothing | On Linux, install `wl-clipboard` or `xclip` |
| "this Python lacks scrypt" | Install Python from python.org or your package manager |
| Forgotten password | It cannot be recovered. Use each website's recovery codes, then set up 2FA again |

## Tests

```
python3 -m unittest discover tests
```

The tests need no extra packages. The images in `tests/` contain only public dummy secrets.

## License

Copyright (C) 2026 Skinoku. Licensed under the [GNU General Public License](LICENSE), version 3.
The program comes without any warranty.
