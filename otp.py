#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""otp.py - encrypted TOTP/HOTP authenticator. One file, standard library only.

    otp.py                      interactive terminal UI
    otp.py code github          print only the current code
    otp.py add GitHub:me        add a secret key or otpauth:// URI (hidden prompt)
    otp.py import export.png    import QR code images (Google Authenticator export)
    otp.py list | rename | remove | passwd

Requires Python 3.8+. See README.md for the security design and its limits.
"""
import argparse
import array
import base64
import binascii
import bisect
import contextlib
import getpass
import hashlib
import hmac
import itertools
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unicodedata
import urllib.parse
import warnings
import zlib

WINDOWS = os.name == "nt"
if WINDOWS:
    import ctypes
    import msvcrt
else:
    import codecs
    import fcntl
    import select
    import signal
    import termios

__version__ = "1.0.0"
MIN_PASSWORD = 8


class OtpError(Exception):
    """An expected failure, shown to the user without a traceback."""


# ======================================================================
# Authenticated encryption: ChaCha20-Poly1305 (RFC 8439)
#
# The standard library offers no cipher, so the RFC construction is written
# out here and checked against the RFC vectors in test_otp.py. Key derivation,
# HMAC and randomness all come from the standard library.
# ======================================================================

def _chacha_block(key_words, counter, nonce_words):
    init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
            *key_words, counter, *nonce_words]
    s = init[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            sa, sb, sc, sd = s[a], s[b], s[c], s[d]
            sa = (sa + sb) & 0xFFFFFFFF
            sd ^= sa
            sd = ((sd << 16) | (sd >> 16)) & 0xFFFFFFFF
            sc = (sc + sd) & 0xFFFFFFFF
            sb ^= sc
            sb = ((sb << 12) | (sb >> 20)) & 0xFFFFFFFF
            sa = (sa + sb) & 0xFFFFFFFF
            sd ^= sa
            sd = ((sd << 8) | (sd >> 24)) & 0xFFFFFFFF
            sc = (sc + sd) & 0xFFFFFFFF
            sb ^= sc
            sb = ((sb << 7) | (sb >> 25)) & 0xFFFFFFFF
            s[a], s[b], s[c], s[d] = sa, sb, sc, sd
    return struct.pack("<16I", *((x + y) & 0xFFFFFFFF for x, y in zip(s, init)))


def _chacha20_xor(key, nonce, data):
    kw, nw = struct.unpack("<8I", key), struct.unpack("<3I", nonce)
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha_block(kw, i // 64 + 1, nw)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], block))
    return bytes(out)


def _poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    acc = 0
    for i in range(0, len(message), 16):
        acc = (acc + int.from_bytes(message[i:i + 16] + b"\x01", "little")) * r
        acc %= (1 << 130) - 5
    acc = (acc + int.from_bytes(key[16:32], "little")) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _aead_tag(key, nonce, ciphertext, aad):
    otk = _chacha_block(struct.unpack("<8I", key), 0, struct.unpack("<3I", nonce))[:32]
    return _poly1305(otk, aad + bytes(-len(aad) % 16) +
                     ciphertext + bytes(-len(ciphertext) % 16) +
                     struct.pack("<QQ", len(aad), len(ciphertext)))


def aead_encrypt(key, nonce, plaintext, aad):
    ciphertext = _chacha20_xor(key, nonce, plaintext)
    return ciphertext + _aead_tag(key, nonce, ciphertext, aad)


def aead_decrypt(key, nonce, sealed, aad):
    """Return the plaintext, or None if the data is not authentic."""
    if len(sealed) < 16:
        return None
    ciphertext, tag = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(tag, _aead_tag(key, nonce, ciphertext, aad)):
        return None
    return _chacha20_xor(key, nonce, ciphertext)


# ======================================================================
# Password-based key derivation
# ======================================================================

def new_kdf():
    """scrypt using 128 MiB, or PBKDF2 where Python was built without scrypt."""
    salt = base64.b64encode(os.urandom(16)).decode()
    if hasattr(hashlib, "scrypt"):
        return {"name": "scrypt", "n": 1 << 17, "r": 8, "p": 1, "salt": salt}
    return {"name": "pbkdf2-sha256", "iterations": 1000000, "salt": salt}


def derive_key(password, kdf):
    # The bounds stop a corrupted or hostile file from exhausting memory or CPU.
    pw = unicodedata.normalize("NFKC", password).encode("utf-8")
    try:
        salt = base64.b64decode(kdf["salt"], validate=True)
        name = kdf["name"]
        if len(salt) < 16:
            raise ValueError
        if name == "scrypt":
            n, r, p = kdf["n"], kdf["r"], kdf["p"]
            if not all(type(v) is int for v in (n, r, p)):
                raise ValueError
            if not (1 << 14 <= n <= 1 << 20 and n & (n - 1) == 0 and r == 8 and 1 <= p <= 4):
                raise ValueError
        elif name == "pbkdf2-sha256":
            iterations = kdf["iterations"]
            if type(iterations) is not int or not 100000 <= iterations <= 20000000:
                raise ValueError
        else:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise OtpError("the vault has invalid key-derivation settings") from None
    if name == "pbkdf2-sha256":
        return hashlib.pbkdf2_hmac("sha256", pw, salt, iterations, 32)
    if not hasattr(hashlib, "scrypt"):
        raise OtpError("this Python lacks scrypt, which the vault needs; "
                       "install Python from python.org or your package manager")
    try:
        return hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, dklen=32,
                              maxmem=128 * n * r * (p + 2))
    except (MemoryError, ValueError) as exc:
        raise OtpError("key derivation failed (about %d MiB of memory is needed): %s"
                       % (128 * n * r >> 20, exc)) from None


# ======================================================================
# Accounts and one-time codes
# ======================================================================

ALGORITHMS = ("SHA1", "SHA256", "SHA512", "MD5")


def clean(text, limit=128):
    """Drop control and invisible characters.

    Names come from QR codes, i.e. from strangers: without this, one could
    embed escape sequences that take over the terminal when displayed.
    """
    return "".join(c for c in str(text) if c.isprintable())[:limit].strip()


def normalize_secret(text):
    s = re.sub(r"[\s-]", "", text).rstrip("=").upper()
    try:
        raw = base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        raw = b""
    if not raw:
        raise OtpError("the secret is not valid Base32 (letters A-Z and digits 2-7)")
    return s


def make_entry(secret, issuer="", name="", type="totp", algorithm="SHA1",
               digits=6, period=30, counter=0):
    issuer, name = clean(issuer), clean(name)
    if issuer and name.lower().startswith(issuer.lower() + ":"):
        name = name[len(issuer) + 1:].strip()
    algorithm = str(algorithm).upper().replace("-", "")
    try:
        digits, period, counter = int(digits), int(period), int(counter)
    except (TypeError, ValueError):
        raise OtpError("digits, period and counter must be numbers") from None
    if not (issuer or name):
        raise OtpError("the account needs a name")
    if type not in ("totp", "hotp"):
        raise OtpError("unsupported OTP type: %s" % clean(type))
    if algorithm not in ALGORITHMS:
        raise OtpError("unsupported algorithm: %s" % clean(algorithm))
    if not 6 <= digits <= 10:
        raise OtpError("digits must be between 6 and 10")
    if not 1 <= period <= 86400:
        raise OtpError("period must be between 1 and 86400 seconds")
    if not 0 <= counter < 1 << 63:
        raise OtpError("counter is out of range")
    return {"issuer": issuer, "name": name, "secret": normalize_secret(secret), "type": type,
            "algorithm": algorithm, "digits": digits, "period": period, "counter": counter}


def label(entry):
    return ":".join(x for x in (entry["issuer"], entry["name"]) if x)


def split_label(text):
    issuer, sep, name = text.partition(":")
    return (issuer, name) if sep else ("", text)


def hotp(entry, counter):
    key = entry["secret"]
    key = base64.b32decode(key + "=" * (-len(key) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), entry["algorithm"].lower()).digest()
    offset = mac[-1] & 15
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** entry["digits"]).zfill(entry["digits"])


def totp(entry, now=None):
    return hotp(entry, int(time.time() if now is None else now) // entry["period"])


def parse_otpauth(uri):
    try:
        u = urllib.parse.urlsplit(uri)
        q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
    except ValueError:
        raise OtpError("malformed otpauth URI") from None
    if "secret" not in q:
        raise OtpError("the otpauth URI contains no secret")
    issuer, name = split_label(urllib.parse.unquote(u.path.lstrip("/")))
    return make_entry(q["secret"], q.get("issuer") or issuer, name, u.netloc.lower(),
                      q.get("algorithm", "SHA1"), q.get("digits", 6),
                      q.get("period", 30), q.get("counter", 0))


def _protobuf(data):
    """Yield (field number, value) from a protobuf message."""
    pos = 0

    def varint():
        nonlocal pos
        value = shift = 0
        while True:
            if pos >= len(data) or shift > 63:
                raise OtpError("corrupted migration data")
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value

    while pos < len(data):
        tag = varint()
        wire = tag & 7
        if wire == 0:
            value = varint()
        elif wire in (1, 2, 5):
            size = varint() if wire == 2 else 8 if wire == 1 else 4
            value = data[pos:pos + size]
            if len(value) != size:
                raise OtpError("corrupted migration data")
            pos += size
        else:
            raise OtpError("corrupted migration data")
        yield tag >> 3, value


def parse_migration(uri):
    """Parse a Google Authenticator export: (entries, warnings, batch info)."""
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(uri).query)
    try:
        data = query["data"][0].replace(" ", "+").replace("-", "+").replace("_", "/")
        payload = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (KeyError, binascii.Error, ValueError):
        raise OtpError("malformed otpauth-migration URI") from None
    entries, notes, batch = [], [], {3: 1, 4: 0, 5: 0}
    for field, value in _protobuf(payload):
        if field in batch and isinstance(value, int):
            batch[field] = value
        if field != 1 or not isinstance(value, bytes):
            continue
        p = dict(_protobuf(value))
        name = ""
        try:
            name = p.get(2, b"").decode("utf-8", "replace")
            issuer = p.get(3, b"").decode("utf-8", "replace")
            if not issuer:
                issuer, name = split_label(name)
            algorithm = {0: "SHA1", 1: "SHA1", 2: "SHA256", 3: "SHA512", 4: "MD5"}[p.get(4, 0)]
            digits = {0: 6, 1: 6, 2: 8}[p.get(5, 0)]
            kind = {0: "totp", 1: "hotp", 2: "totp"}[p.get(6, 0)]
            entries.append(make_entry(base64.b32encode(p.get(1, b"")).decode(),
                                      issuer, name or "imported", kind, algorithm, digits,
                                      30, p.get(7, 0)))
        except (KeyError, AttributeError, TypeError, OtpError) as exc:
            notes.append("skipped %s: %s" % (
                clean(name) or "an account",
                exc if isinstance(exc, OtpError) else "unsupported settings"))
    return entries, notes, (batch[5], batch[4], batch[3])


URI_RE = re.compile(r"otpauth(?:-migration)?://[^\s\"'<>]+", re.I)


def parse_uris(texts):
    """Parse any mix of otpauth:// and otpauth-migration:// URIs found in texts."""
    entries, notes, batches = [], [], {}
    for text in texts:
        for uri in URI_RE.findall(text):
            if uri.lower().startswith("otpauth-migration:"):
                found, more, (batch_id, index, size) = parse_migration(uri)
                entries += found
                notes += more
                batches.setdefault((batch_id, size), set()).add(index)
            else:
                entries.append(parse_otpauth(uri))
    for (_, size), seen in batches.items():
        if len(seen) < size:
            notes.append("this export has %d QR codes but only %d were read; "
                         "import the others too" % (size, len(seen)))
    return entries, notes


def merge_entries(existing, new):
    """Append new entries, skipping exact repeats and keeping labels unique."""
    def identity(e):
        return tuple(e[k] for k in ("secret", "type", "algorithm", "digits", "period"))

    added = []
    for entry in new:
        same = [e for e in existing if identity(e) == identity(entry)]
        if any(re.sub(r" \(\d+\)$", "", label(e)) == label(entry) for e in same):
            continue
        entry = dict(entry)
        field = "name" if entry["name"] else "issuer"
        base, taken = entry[field], {label(e).lower() for e in existing}
        for i in itertools.count(2):
            if label(entry).lower() not in taken:
                break
            entry[field] = "%s (%d)" % (base, i)
        existing.append(entry)
        added.append(entry)
    return added


def find_entry(entries, query):
    q = query.lower()
    hits = ([e for e in entries if label(e).lower() == q] or
            [e for e in entries if q in (e["issuer"].lower(), e["name"].lower())] or
            [e for e in entries if q in label(e).lower()])
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise OtpError("%r matches several accounts: %s"
                       % (query, ", ".join(sorted(label(e) for e in hits))))
    raise OtpError("no account matches %r" % query)


# ======================================================================
# Encrypted vault file
# ======================================================================

class WrongPassword(OtpError):
    pass


class VaultChanged(OtpError):
    pass


def default_vault_path():
    if os.environ.get("OTP_VAULT"):
        return os.environ["OTP_VAULT"]
    if WINDOWS:
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "otp-generator", "vault.json")


class Vault:
    """Accounts held in memory plus the derived key needed to save them."""

    FORMAT, VERSION = "otp-generator-vault", 1

    def __init__(self, path, key, kdf, entries):
        self.path, self._key, self._kdf, self.entries = path, key, kdf, entries

    @classmethod
    def create(cls, path, password):
        path = os.path.realpath(path)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        kdf = new_kdf()
        vault = cls(path, derive_key(password, kdf), kdf, [])
        with vault._lock():
            if os.path.exists(path):
                raise OtpError("a vault already exists at %s" % path)
            vault._write()
        return vault

    @classmethod
    def open(cls, path, password):
        path = os.path.realpath(path)
        doc = cls._read(path)
        key = derive_key(password, doc["kdf"])
        return cls(path, key, doc["kdf"], cls._decrypt(doc, key))

    @classmethod
    def _read(cls, path):
        try:
            with open(path, "rb") as fh:
                doc = json.loads(fh.read().decode("utf-8"))
        except OSError as exc:
            raise OtpError("cannot read the vault: %s" % exc) from None
        except ValueError:
            raise OtpError("the vault file is corrupted (not valid JSON)") from None
        if (not isinstance(doc, dict) or doc.get("format") != cls.FORMAT
                or not isinstance(doc.get("kdf"), dict)):
            raise OtpError("%s is not a vault file" % path)
        if doc.get("version") != cls.VERSION:
            raise OtpError("this vault was made by a newer version of the program")
        return doc

    @classmethod
    def _aad(cls, kdf):
        # Authenticates the header too, so it cannot be altered unnoticed.
        return json.dumps([cls.FORMAT, cls.VERSION, "chacha20-poly1305", kdf],
                          sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def _decrypt(cls, doc, key):
        try:
            nonce = base64.b64decode(doc["nonce"], validate=True)
            sealed = base64.b64decode(doc["ciphertext"], validate=True)
            if len(nonce) != 12:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise OtpError("the vault file is corrupted") from None
        plain = aead_decrypt(key, nonce, sealed, cls._aad(doc["kdf"]))
        if plain is None:
            raise WrongPassword("wrong password, or the vault file was modified")
        return json.loads(plain.decode("utf-8"))

    @contextlib.contextmanager
    def _lock(self):
        """Keep two running copies from overwriting each other's changes."""
        fd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if WINDOWS:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if WINDOWS:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)

    def _write(self):
        nonce = os.urandom(12)  # never reused: every save draws a new one
        plain = json.dumps(self.entries, ensure_ascii=False).encode("utf-8")
        sealed = aead_encrypt(self._key, nonce, plain, self._aad(self._kdf))
        doc = {"format": self.FORMAT, "version": self.VERSION, "kdf": self._kdf,
               "cipher": "chacha20-poly1305", "nonce": base64.b64encode(nonce).decode(),
               "ciphertext": base64.b64encode(sealed).decode()}
        # Write beside the target, then rename: a crash never truncates the vault.
        # mkstemp creates the file readable by its owner only.
        directory = os.path.dirname(self.path)
        fd, tmp = tempfile.mkstemp(prefix=".vault-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        if not WINDOWS:
            with contextlib.suppress(OSError):
                dirfd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(dirfd)
                finally:
                    os.close(dirfd)

    def _reload(self):
        doc = self._read(self.path)
        if doc["kdf"] != self._kdf:
            raise VaultChanged("the vault password was changed elsewhere; unlock again")
        self.entries = self._decrypt(doc, self._key)

    def update(self, change):
        """Apply change(entries) to the latest contents on disk and save."""
        with self._lock():
            self._reload()
            result = change(self.entries)
            self._write()
        return result

    def add(self, new):
        return self.update(lambda entries: merge_entries(entries, new))

    def next_hotp(self, name):
        """Use up one counter value, saving before the code is revealed."""
        def change(entries):
            entry = find_entry(entries, name)
            entry["counter"] += 1
            return hotp(entry, entry["counter"] - 1)
        return self.update(change)

    def rename(self, old, new):
        issuer, name = split_label(new)

        def change(entries):
            entry = find_entry(entries, old)
            renamed = make_entry(**dict(entry, issuer=issuer, name=name))
            if any(e is not entry and label(e).lower() == label(renamed).lower()
                   for e in entries):
                raise OtpError("another account is already called %s" % label(renamed))
            entry.update(renamed)
            return entry
        return self.update(change)

    def remove(self, name):
        self.update(lambda entries: entries.remove(find_entry(entries, name)))

    def change_password(self, password):
        kdf = new_kdf()
        key = derive_key(password, kdf)
        with self._lock():
            self._reload()
            self._key, self._kdf = key, kdf
            self._write()


# ======================================================================
# Image loading: grayscale pixels from PNG and JPEG
# ======================================================================

MAX_PIXELS = 100000000


def _check_size(w, h):
    if not (0 < w and 0 < h and w * h <= MAX_PIXELS):
        raise OtpError("the image has unsupported dimensions")


def _png_plane(raw, pos, rowbytes, height, offset, bpp):
    """Undo PNG row filters for one byte channel; channels are independent."""
    n = len(range(offset, rowbytes, bpp))
    prev, rows = bytes(n), []
    for _ in range(height):
        kind = raw[pos]
        cur = raw[pos + 1 + offset:pos + 1 + rowbytes:bpp]
        pos += rowbytes + 1
        if kind == 1:
            cur = bytes(itertools.accumulate(cur, lambda a, b: (a + b) & 255))
        elif kind == 2:
            cur = bytes([(a + b) & 255 for a, b in zip(cur, prev)])
        elif kind == 3:
            out, left = bytearray(), 0
            for x, up in zip(cur, prev):
                left = (x + ((left + up) >> 1)) & 255
                out.append(left)
            cur = bytes(out)
        elif kind == 4:
            out, left, corner = bytearray(), 0, 0
            for x, up in zip(cur, prev):
                pa, pb = abs(up - corner), abs(left - corner)
                pc = abs(left + up - 2 * corner)
                pred = left if pa <= pb and pa <= pc else up if pb <= pc else corner
                left = (x + pred) & 255
                corner = up
                out.append(left)
            cur = bytes(out)
        elif kind:
            raise OtpError("the PNG file is corrupted")
        rows.append(cur)
        prev = cur
    return rows


def load_png(data):
    pos, idat, palette, alpha, header = 8, [], b"", b"", None
    while pos + 8 <= len(data):
        size, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + size]
        pos += size + 12
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"PLTE":
            palette = body
        elif kind == b"tRNS":
            alpha = body
        elif kind == b"IDAT":
            idat.append(body)
        elif kind == b"IEND":
            break
    if not header:
        raise OtpError("the PNG file is corrupted")
    w, h, depth, color, _, _, interlace = header
    _check_size(w, h)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
    if not channels or depth not in (1, 2, 4, 8, 16) or (depth < 8 and channels > 1):
        raise OtpError("the PNG file is corrupted")
    bpp = max(1, channels * depth // 8)
    passes = [(0, 0, 1, 1)] if not interlace else [
        (0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
        (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)]
    layout, total = [], 0
    for x0, y0, dx, dy in passes:
        pw, ph = len(range(x0, w, dx)), len(range(y0, h, dy))
        if pw and ph:
            rowbytes = (pw * channels * depth + 7) // 8
            layout.append((x0, y0, dx, dy, pw, ph, rowbytes, total))
            total += (rowbytes + 1) * ph
    # Bounded inflate: a small file cannot expand without limit.
    raw = zlib.decompressobj().decompress(b"".join(idat), total)
    if len(raw) < total:
        raise OtpError("the PNG file is truncated")

    if color == 3:
        lut = bytearray(256)
        for i in range(min(256, len(palette) // 3)):
            r, g, b = palette[3 * i:3 * i + 3]
            a = alpha[i] if i < len(alpha) else 255
            lut[i] = ((299 * r + 587 * g + 114 * b) // 1000 * a + 255 * (255 - a)) // 255
    else:
        top = (1 << min(depth, 8)) - 1
        lut = bytes(min(i, top) * 255 // top for i in range(256))
    if depth < 8:
        mask, shifts = (1 << depth) - 1, range(8 - depth, -1, -depth)
        unpack = [bytes(lut[(i >> s) & mask] for s in shifts) for i in range(256)]

    # Green stands in for brightness, which is ample for a QR code.
    gray_offset = depth // 8 if color in (2, 6) else 0
    alpha_offset = {4: 1, 6: 3}.get(color, 0) * depth // 8
    out = bytearray(w * h)
    for x0, y0, dx, dy, pw, ph, rowbytes, start in layout:
        rows = _png_plane(raw, start, rowbytes, ph, gray_offset, bpp)
        masks = _png_plane(raw, start, rowbytes, ph, alpha_offset, bpp) if alpha_offset else None
        for i, row in enumerate(rows):
            if depth < 8:
                row = b"".join([unpack[v] for v in row])[:pw]
            elif color == 3:
                row = row.translate(lut)
            if masks and min(masks[i]) < 255:  # blend transparency onto white
                row = bytes([(g * a + 255 * (255 - a)) // 255 for g, a in zip(row, masks[i])])
            y = y0 + i * dy
            out[y * w + x0:(y + 1) * w:dx] = row
    return bytes(out), w, h


ZIGZAG = (0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34,
          27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37,
          44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63)


class Jpeg:
    """Baseline and progressive JPEG decoder for the brightness channel only."""

    def __init__(self, data):
        self.frame = None
        self.quant, self.huff = {}, {}
        self.restart = 0
        pos = 2
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue
            marker = data[pos + 1]
            if marker == 0xFF:
                pos += 1
                continue
            if marker == 0xD9:
                break
            if marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD8:
                pos += 2
                continue
            size = struct.unpack(">H", data[pos + 2:pos + 4])[0]
            body = data[pos + 4:pos + 2 + size]
            pos += 2 + size
            if marker == 0xDB:
                self._read_quant(body)
            elif marker == 0xC4:
                self._read_huffman(body)
            elif marker in (0xC0, 0xC1, 0xC2):
                self._read_frame(body, marker == 0xC2)
            elif 0xC3 <= marker <= 0xCF and marker != 0xCC:
                raise OtpError("this kind of JPEG is not supported; convert it to PNG")
            elif marker == 0xDD:
                self.restart = struct.unpack(">H", body[:2])[0]
            elif marker == 0xDA:
                end = re.compile(rb"\xff+[^\x00\xd0-\xd7\xff]").search(data, pos)
                end = end.start() if end else len(data)
                self._read_scan(body, data[pos:end])
                pos = end
        if not self.frame:
            raise OtpError("the JPEG file is corrupted")

    def _read_quant(self, body):
        pos = 0
        while pos < len(body):
            wide, index = body[pos] >> 4, body[pos] & 15
            size = 128 if wide else 64
            values = struct.unpack(">64H" if wide else "64B", body[pos + 1:pos + 1 + size])
            table = [0] * 64
            for k, v in enumerate(values):
                table[ZIGZAG[k]] = v
            self.quant[index] = table
            pos += 1 + size

    def _read_huffman(self, body):
        pos = 0
        while pos + 17 <= len(body):
            index, counts = body[pos], body[pos + 1:pos + 17]
            pos += 17
            table = []  # indexed by the next 16 bits; holds length << 8 | symbol
            for length, count in enumerate(counts, 1):
                for symbol in body[pos:pos + count]:
                    table += [length << 8 | symbol] * (1 << (16 - length))
                pos += count
            if len(table) > 65536:
                raise OtpError("the JPEG file is corrupted")
            self.huff[index] = table + [0] * (65536 - len(table))

    def _read_frame(self, body, progressive):
        precision, h, w, count = struct.unpack(">BHHB", body[:6])
        if precision != 8 or self.frame:
            raise OtpError("this kind of JPEG is not supported; convert it to PNG")
        _check_size(w, h)
        comps = []
        for i in range(count):
            cid, sampling, tq = body[6 + 3 * i:9 + 3 * i]
            comps.append({"id": cid, "h": sampling >> 4, "v": sampling & 15, "tq": tq})
        if not comps or not all(1 <= c["h"] <= 4 and 1 <= c["v"] <= 4 for c in comps):
            raise OtpError("the JPEG file is corrupted")
        hmax, vmax = max(c["h"] for c in comps), max(c["v"] for c in comps)
        self.mcux, self.mcuy = -(-w // (8 * hmax)), -(-h // (8 * vmax))
        for c in comps:
            c["w"], c["height"] = -(-w * c["h"] // hmax), -(-h * c["v"] // vmax)
            c["stride"] = self.mcux * c["h"]
        luma = comps[0]
        self.coefs = array.array("h", bytes(128 * luma["stride"] * self.mcuy * luma["v"]))
        self.frame, self.progressive = comps, progressive

    def _read_scan(self, header, data):
        if not self.frame:
            raise OtpError("the JPEG file is corrupted")
        count = header[0]
        scan = []
        for i in range(count):
            cid, tables = header[1 + 2 * i:3 + 2 * i]
            comp = next((c for c in self.frame if c["id"] == cid), None)
            if comp is None:
                raise OtpError("the JPEG file is corrupted")
            scan.append((comp, self.huff.get(tables >> 4), self.huff.get(16 | tables & 15)))
        luma = self.frame[0]
        if all(comp is not luma for comp, _, _ in scan):
            return
        ss, se, approx = header[1 + 2 * count:4 + 2 * count]
        if not self.progressive:
            ss, se, approx = 0, 63, 0
        if se > 63 or ss > se:
            raise OtpError("the JPEG file is corrupted")

        # Plan one MCU as (component number, is luma, dx, dy, tables).
        if count == 1:
            comp, dc, ac = scan[0]
            columns, rows = -(-comp["w"] // 8), -(-comp["height"] // 8)
            plan = [(0, True, 0, 0, dc, ac)]
            hs = vs = 1
        else:
            columns, rows = self.mcux, self.mcuy
            plan = [(n, comp is luma, x, y, dc, ac) for n, (comp, dc, ac) in enumerate(scan)
                    for y in range(comp["v"]) for x in range(comp["h"])]
            hs, vs = luma["h"], luma["v"]
        stride = luma["stride"]
        total = columns * rows
        interval = self.restart or total
        segments = re.split(rb"\xff[\xd0-\xd7]", data)
        first = 0
        for segment in segments:
            if first >= total:
                break
            decode = self._block_decoder(segment.replace(b"\xff\x00", b"\xff"),
                                         ss, se, approx >> 4, approx & 15)
            for mcu in range(first, min(first + interval, total)):
                my, mx = divmod(mcu, columns)
                for n, is_luma, x, y, dc, ac in plan:
                    base = 64 * ((my * vs + y) * stride + mx * hs + x) if is_luma else -1
                    decode(n, base, dc, ac)
            first += interval

    def _block_decoder(self, seg, ss, se, high, low):
        coefs, zigzag = self.coefs, ZIGZAG
        limit = len(seg) + 8
        seg += bytes(1024)
        acc = nbits = pos = eobrun = 0
        pred = [0, 0, 0, 0]

        def baseline(n, base, dc, ac):
            # Kept inline because it runs for every block of a photo.
            nonlocal acc, nbits, pos
            a, nb, p = acc, nbits, pos
            k, table = 0, dc
            while k < 64:
                if nb < 32:
                    a = (a & ((1 << nb) - 1)) << 32 | int.from_bytes(seg[p:p + 4], "big")
                    p += 4
                    nb += 32
                code = table[a >> (nb - 16) & 0xFFFF]
                if not code:
                    raise OtpError("the JPEG file is corrupted")
                nb -= code >> 8
                size = code & 15
                if k:
                    run = code >> 4 & 15
                    if not size:
                        if run < 15:
                            break
                        k += 16
                        continue
                    k += run
                value = 0
                if size:
                    nb -= size
                    value = a >> nb & ((1 << size) - 1)
                    if value < 1 << (size - 1):
                        value -= (1 << size) - 1
                if not k:
                    table = ac
                    pred[n] = value = pred[n] + value
                if base >= 0 and k < 64:
                    coefs[base + zigzag[k]] = value
                k += 1
            acc, nbits, pos = a, nb, p
            if p > limit:
                raise OtpError("the JPEG file is truncated")

        def bits(count):
            nonlocal acc, nbits, pos
            if nbits < count:
                if pos > limit:
                    raise OtpError("the JPEG file is truncated")
                acc = (acc & ((1 << nbits) - 1)) << 32 | int.from_bytes(seg[pos:pos + 4], "big")
                pos += 4
                nbits += 32
            nbits -= count
            return acc >> nbits & ((1 << count) - 1)

        def symbol(table):
            nonlocal nbits
            code = table[bits(16)]
            if not code:
                raise OtpError("the JPEG file is corrupted")
            nbits += 16 - (code >> 8)
            return code & 255

        def signed(size):
            value = bits(size) if size else 0
            return value - (1 << size) + 1 if size and value < 1 << (size - 1) else value

        def dc_first(n, base, dc, ac):
            pred[n] += signed(symbol(dc) & 15)
            if base >= 0:
                coefs[base] = pred[n] << low

        def dc_refine(n, base, dc, ac):
            if bits(1) and base >= 0:
                coefs[base] |= 1 << low

        def ac_first(n, base, dc, ac):
            nonlocal eobrun
            if eobrun:
                eobrun -= 1
                return
            k = ss
            while k <= se:
                code = symbol(ac)
                run, size = code >> 4, code & 15
                if size:
                    k += run
                    value = signed(size) << low
                    if k <= se:
                        coefs[base + zigzag[k]] = value
                    k += 1
                elif run == 15:
                    k += 16
                else:
                    eobrun = (1 << run) - 1 + (bits(run) if run else 0)
                    break

        def refine(i):
            value = coefs[i]
            if bits(1) and not value & 1 << low:
                coefs[i] = value + (1 << low if value > 0 else -1 << low)

        def ac_refine(n, base, dc, ac):
            nonlocal eobrun
            k = ss
            if not eobrun:
                while k <= se:
                    code = symbol(ac)
                    run, value = code >> 4, 0
                    if code & 15:
                        value = 1 << low if bits(1) else -1 << low
                    elif run < 15:
                        eobrun = (1 << run) + (bits(run) if run else 0)
                        break
                    while k <= se:
                        i = base + zigzag[k]
                        k += 1
                        if coefs[i]:
                            refine(i)
                        elif run:
                            run -= 1
                        else:
                            if value:
                                coefs[i] = value
                            break
            if eobrun:
                for j in range(k, se + 1):
                    if coefs[base + zigzag[j]]:
                        refine(base + zigzag[j])
                eobrun -= 1

        if not self.progressive:
            return baseline
        if ss == 0:
            return dc_refine if high else dc_first
        return ac_refine if high else ac_first

    def render(self, s):
        """Pixels at s/8 of full size (s = 1, 2, 4, 8) using an s-point inverse DCT."""
        comp = self.frame[0]
        quant = self.quant.get(comp["tq"])
        if not quant:
            raise OtpError("the JPEG file is corrupted")
        stride = comp["stride"]
        w, h = -(-comp["w"] * s // 8), -(-comp["height"] * s // 8)
        line = stride * s
        out = bytearray(line * (-(-h // s)) * s)
        basis = [[math.sqrt((2 if u else 1) / 8) * math.cos((2 * x + 1) * u * math.pi / (2 * s))
                  for u in range(s)] for x in range(s)]
        used = [(v, [(u, v * 8 + u, quant[v * 8 + u]) for u in range(s)]) for v in range(s)]
        coefs, span = self.coefs, range(s)
        for by in range(-(-h // s)):
            for bx in range(stride):
                base = 64 * (by * stride + bx)
                block = coefs[base:base + 64]
                at = by * s * line + bx * s
                active = []  # (vertical frequency, horizontally transformed row)
                flat = True
                for v, cells in used:
                    terms = [(u, block[i] * q) for u, i, q in cells if block[i]]
                    if terms:
                        if v or len(terms) > 1 or terms[0][0]:
                            flat = False
                        active.append((v, [sum([c * b[u] for u, c in terms]) for b in basis]))
                if flat:
                    value = int(block[0] * quant[0] / 8 + 128.5)
                    fill = bytes([0 if value < 0 else 255 if value > 255 else value]) * s
                    for y in span:
                        out[at + y * line:at + y * line + s] = fill
                    continue
                for y in span:
                    b = basis[y]
                    row = [128.5] * s
                    for v, values in active:
                        factor = b[v]
                        row = [r + factor * x for r, x in zip(row, values)]
                    out[at + y * line:at + y * line + s] = bytes(
                        [0 if r < 0 else 255 if r > 255 else int(r) for r in row])
        if line != w:
            out = b"".join([out[y * line:y * line + w] for y in range(h)])
        return bytes(out[:w * h]), w, h


def halve(image):
    """Shrink by two, averaging 2x2 squares; also suppresses camera noise."""
    data, w, h = image
    w2, h2 = w // 2, h // 2
    rows = []
    for y in range(h2):
        a = data[2 * y * w:2 * y * w + 2 * w2]
        b = data[(2 * y + 1) * w:(2 * y + 1) * w + 2 * w2]
        rows.append(bytes([(p + q + r + s) >> 2 for p, q, r, s in
                           zip(a[::2], a[1::2], b[::2], b[1::2])]))
    return b"".join(rows), w2, h2


def image_versions(data):
    """Yield (pixels, width, height) at the resolutions worth scanning, best first."""
    if data.startswith(b"\xff\xd8"):
        jpeg = Jpeg(data)
        longest = max(jpeg.frame[0]["w"], jpeg.frame[0]["height"])
        sizes = [s for s in (8, 4, 2, 1) if longest * s <= 8 * 1400] or [1]
        for s in [sizes[0]] + [s for s in (2, 4, 8) if s > sizes[0]]:
            yield jpeg.render(s)
        return
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        image = load_png(data)
    else:
        try:  # Other formats work if the optional Pillow package is present.
            import io
            from PIL import Image
        except ImportError:
            raise OtpError("only PNG and JPEG images are supported; convert the image "
                           "first (or install Pillow)") from None
        try:
            with Image.open(io.BytesIO(data)) as picture:
                _check_size(*picture.size)
                picture = picture.convert("L")
                image = picture.tobytes(), picture.width, picture.height
        except Exception as exc:
            raise OtpError("cannot read the image: %s" % clean(exc)) from None
    versions = [image]
    while max(versions[-1][1:]) > 1600:
        versions.append(halve(versions[-1]))
    yield from reversed(versions)
    if len(versions) == 1 and min(image[1:]) > 100:
        yield halve(image)


# ======================================================================
# QR code reader (ISO/IEC 18004)
# ======================================================================

# Per version 1..40 at levels L, M, Q, H.
_ECC_PER_BLOCK = (
    (7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
     28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
     26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    (13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30,
     28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28,
     30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30))
_BLOCKS = (
    (1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
     8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),
    (1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
     17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),
    (1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20,
     23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
    (1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25,
     25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81))

_EXP, _LOG = [1] * 512, [0] * 256
for _i in range(1, 512):
    _EXP[_i] = _EXP[_i - 1] << 1 ^ (0x11D if _EXP[_i - 1] & 128 else 0)
for _i in range(255):
    _LOG[_EXP[_i]] = _i


def _mul(a, b):
    return _EXP[_LOG[a] + _LOG[b]] if a and b else 0


def _poly_eval(poly, x):  # lowest power first
    result = 0
    for c in reversed(poly):
        result = _mul(result, x) ^ c
    return result


def rs_correct(block, ecc):
    """Reed-Solomon error correction; returns the data bytes or None."""
    def syndromes(message):
        out = []
        for i in range(ecc):
            value = 0
            for c in message:
                value = (_EXP[_LOG[value] + i] if value else 0) ^ c
            out.append(value)
        return out

    synd = syndromes(block)
    if not any(synd):
        return block[:-ecc]
    sigma, prev, length, gap, last = [1], [1], 0, 1, 1  # Berlekamp-Massey
    for n in range(ecc):
        delta = synd[n]
        for i in range(1, min(length, len(sigma) - 1) + 1):
            delta ^= _mul(sigma[i], synd[n - i])
        if not delta:
            gap += 1
            continue
        factor = _mul(delta, _EXP[255 - _LOG[last]])
        shifted = [0] * gap + [_mul(factor, c) for c in prev]
        updated = [a ^ b for a, b in itertools.zip_longest(sigma, shifted, fillvalue=0)]
        if 2 * length <= n:
            prev, last, length, gap = sigma, delta, n + 1 - length, 1
        else:
            gap += 1
        sigma = updated
    if 2 * length > ecc:
        return None
    size = len(block)
    roots = [i for i in range(size) if _poly_eval(sigma, _EXP[255 - i]) == 0]
    if len(roots) != length:
        return None
    omega = [0] * ecc
    for i, a in enumerate(sigma):
        for j in range(ecc - i):
            omega[i + j] ^= _mul(a, synd[j])
    derivative = [c if i % 2 else 0 for i, c in enumerate(sigma)][1:]
    fixed = bytearray(block)
    for i in roots:  # Forney
        inverse = _EXP[255 - i]
        bottom = _poly_eval(derivative, inverse)
        if not bottom:
            return None
        value = _mul(_poly_eval(omega, inverse), _EXP[255 - _LOG[bottom]])
        fixed[size - 1 - i] ^= _mul(value, _EXP[i])
    return None if any(syndromes(fixed)) else bytes(fixed[:-ecc])


def alignment_positions(version):
    if version == 1:
        return []
    count = version // 7 + 2
    step = 26 if version == 32 else (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    last = version * 4 + 10
    return [6] + [last - i * step for i in range(count - 2, -1, -1)]


def alignment_centers(version):
    pos = alignment_positions(version)
    corners = {(6, 6), (6, pos[-1]), (pos[-1], 6)} if pos else set()
    return [(x, y) for y in pos for x in pos if (x, y) not in corners]


def _format_codes():
    for data in range(32):
        rem = data
        for _ in range(10):
            rem = rem << 1 ^ (rem >> 9) * 0x537
        yield data, (data << 10 | rem) ^ 0x5412


_FORMATS = list(_format_codes())
_MASKS = (
    lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0, lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0, lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)


def decode_matrix(m):
    """Decode a square matrix of modules, m[y][x] = 1 for dark; text or None."""
    dim = len(m)
    version = (dim - 17) // 4
    first = ([m[i][8] for i in range(6)] + [m[7][8], m[8][8], m[8][7]] +
             [m[8][14 - i] for i in range(9, 15)])
    second = [m[8][dim - 1 - i] for i in range(8)] + [m[dim - 15 + i][8] for i in range(8, 15)]
    ranked = []
    for copy in (first, second):
        got = sum(bit << i for i, bit in enumerate(copy))
        ranked += [(bin(got ^ code).count("1"), data) for data, code in _FORMATS]
    errors, data = min(ranked)
    if errors > 3:
        return None
    level, mask = {1: 0, 0: 1, 3: 2, 2: 3}[data >> 3], _MASKS[data & 7]

    reserved = [bytearray(dim) for _ in range(dim)]

    def reserve(x, y, w, h):
        for row in reserved[y:y + h]:
            row[x:x + w] = b"\x01" * w

    reserve(0, 0, 9, 9)
    reserve(dim - 8, 0, 8, 9)
    reserve(0, dim - 8, 9, 8)
    reserve(6, 0, 1, dim)
    reserve(0, 6, dim, 1)
    for x, y in alignment_centers(version):
        reserve(x - 2, y - 2, 5, 5)
    if version >= 7:
        reserve(dim - 11, 0, 3, 6)
        reserve(0, dim - 11, 6, 3)

    bits = []
    right = dim - 1
    while right > 0:
        if right == 6:
            right = 5
        rows = range(dim - 1, -1, -1) if (right + 1) & 2 == 0 else range(dim)
        for y in rows:
            for x in (right, right - 1):
                if not reserved[y][x]:
                    bits.append(m[y][x] ^ mask(x, y))
        right -= 2
    raw = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) // 8 * 8, 8))

    count, ecc = _BLOCKS[level][version - 1], _ECC_PER_BLOCK[level][version - 1]
    short = count - len(raw) % count  # blocks that are one byte shorter
    data_len = len(raw) // count - ecc
    blocks = [bytearray() for _ in range(count)]
    it = iter(raw)
    for i in range(data_len + 1):
        for j in range(count):
            if i < data_len or j >= short:
                blocks[j].append(next(it))
    for _ in range(ecc):
        for block in blocks:
            block.append(next(it))
    message = b""
    for block in blocks:
        fixed = rs_correct(bytes(block), ecc)
        if fixed is None:
            return None
        message += fixed
    return _decode_segments(message, version)


def _decode_segments(message, version):
    value, left = int.from_bytes(message, "big"), len(message) * 8

    def take(n):
        nonlocal left
        if n > left:
            raise ValueError
        left -= n
        return value >> left & ((1 << n) - 1)

    size = 0 if version < 10 else 1 if version < 27 else 2
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    out = bytearray()
    try:
        while left >= 4:
            mode = take(4)
            if mode == 0:
                break
            if mode == 1:
                n = take((10, 12, 14)[size])
                while n > 0:
                    k = min(n, 3)
                    out += str(take((0, 4, 7, 10)[k])).zfill(k).encode()
                    n -= k
            elif mode == 2:
                n = take((9, 11, 13)[size])
                while n > 1:
                    a, b = divmod(take(11), 45)
                    out += (alphabet[a] + alphabet[b]).encode()
                    n -= 2
                if n:
                    out += alphabet[take(6)].encode()
            elif mode == 4:
                out += bytes(take(8) for _ in range(take((8, 16, 16)[size])))
            elif mode == 7:  # character set marker; the text is read as UTF-8 anyway
                first = take(8)
                take(0 if first < 128 else 8 if first < 192 else 16)
            else:
                return None
    except (ValueError, IndexError):
        return None
    return out.decode("utf-8", "replace")


def _otsu(data):
    counts = [0] * 256
    for i in range(256):
        counts[i] = data.count(i)
    total, weighted = len(data), sum(i * c for i, c in enumerate(counts))
    best, threshold, n, s = -1, 127, 0, 0
    for i, c in enumerate(counts):
        n += c
        s += i * c
        if 0 < n < total:
            spread = (s * total - weighted * n) ** 2 / (n * (total - n))
            if spread > best:
                best, threshold = spread, i
    return threshold


def _binarize_global(data, w, h):
    t = _otsu(data)
    return data.translate(bytes(1 if i <= t else 0 for i in range(256)))


def _binarize_local(data, w, h):
    """Threshold against the neighbourhood average, for uneven lighting."""
    size = 8
    bw, bh = -(-w // size), -(-h // size)
    integral = [[0] * (bw + 1)]
    for by in range(bh):
        sums = [0] * bw
        rows = range(by * size, min(h, (by + 1) * size))
        for y in rows:
            row = data[y * w:(y + 1) * w]
            sums = [s + sum(row[x:x + size]) for s, x in zip(sums, range(0, w, size))]
        means = [s / (len(rows) * min(size, w - i * size)) for i, s in enumerate(sums)]
        above = integral[-1]
        integral.append([0] + [a + b for a, b in zip(itertools.accumulate(means), above[1:])])
    radius = max(2, max(bw, bh) // 12)
    tables = [bytes(1 if i <= t else 0 for i in range(256)) for t in range(256)]
    out = []
    for by in range(bh):
        y0, y1 = max(0, by - radius), min(bh, by + radius + 1)
        top, bottom = integral[y0], integral[y1]
        pick = []
        for bx in range(bw):
            x0, x1 = max(0, bx - radius), min(bw, bx + radius + 1)
            mean = (bottom[x1] - bottom[x0] - top[x1] + top[x0]) / ((y1 - y0) * (x1 - x0))
            pick.append((bx * size, tables[max(0, min(255, int(mean * 0.9)))]))
        for y in range(by * size, min(h, (by + 1) * size)):
            row = data[y * w:(y + 1) * w]
            out.extend([row[x:x + size].translate(t) for x, t in pick])
    return b"".join(out)


_DARK = re.compile(b"\x01+")


def _finder_at(spans, i):
    """If dark run i is the middle of a 1:1:3:1:1 pattern: (centre, module size)."""
    if not 0 < i < len(spans) - 1:
        return None
    a, b = spans[i]
    left, right = spans[i - 1], spans[i + 1]
    parts = (left[1] - left[0], a - left[1], right[0] - b, right[1] - right[0])
    unit = (sum(parts) + b - a) / 7
    if unit < 1 or abs(b - a - 3 * unit) > 1.5 * unit:
        return None
    if any(abs(p - unit) > 0.7 * unit for p in parts):
        return None
    return (a + b) / 2, unit


def _find_finders(bits, w, h):
    rows, cols, found = {}, {}, []

    def spans_of(cache, index, line):
        if index not in cache:
            cache[index] = [m.span() for m in _DARK.finditer(line())]
        return cache[index]

    def check(spans, at):
        return _finder_at(spans, bisect.bisect_right(spans, (at, 1 << 30)) - 1)

    step = 2 if h > 400 else 1
    for y in range(0, h, step):
        spans = spans_of(rows, y, lambda: bits[y * w:(y + 1) * w])
        for i in range(1, len(spans) - 1):
            hit = _finder_at(spans, i)
            if not hit:
                continue
            x = int(hit[0])
            vertical = check(spans_of(cols, x, lambda: bits[x::w]), y)
            if not vertical or not 0.4 < vertical[1] / hit[1] < 2.5:
                continue
            cy = int(vertical[0])
            again = check(spans_of(rows, cy, lambda: bits[cy * w:(cy + 1) * w]), x)
            if not again:
                continue
            cx, cy, unit = again[0], vertical[0], (again[1] + vertical[1]) / 2
            for f in found:
                if abs(f[0] - cx) < 2 * unit and abs(f[1] - cy) < 2 * unit:
                    n = f[3]
                    f[:] = [(f[0] * n + cx) / (n + 1), (f[1] * n + cy) / (n + 1),
                            (f[2] * n + unit) / (n + 1), n + 1]
                    break
            else:
                found.append([cx, cy, unit, 1])
    # A real centre is three modules tall, so many rows cross it; chance ones few.
    found = [f for f in found if f[3] * step >= 1.2 * f[2]]
    found.sort(key=lambda f: -f[3])
    return [tuple(f[:3]) for f in found[:18]]


def _triples(finders):
    """Rank finder triples by how square a corner they form: (corner, right, down)."""
    ranked = []
    for trio in itertools.combinations(finders, 3):
        units = [f[2] for f in trio]
        if max(units) > 2 * min(units):
            continue
        sides = sorted((math.dist(p[:2], q[:2]), r) for p, q, r in
                       (trio, trio[1:] + trio[:1], trio[2:] + trio[:2]))
        (a, _), (b, _), (c, corner) = sides
        if a < 9 * min(units) or b > 1.8 * a:
            continue
        square = c * c / (a * a + b * b)
        if not 0.6 < square < 1.5:
            continue
        p, q = [f for f in trio if f is not corner]
        cross = ((p[0] - corner[0]) * (q[1] - corner[1]) -
                 (p[1] - corner[1]) * (q[0] - corner[0]))
        if cross < 0:
            p, q = q, p
        score = abs(square - 1) + (b / a - 1) + (max(units) / min(units) - 1)
        ranked.append((score, corner, p, q))
    ranked.sort(key=lambda t: t[0])
    return [t[1:] for t in ranked[:40]]


def _homography(source, target):
    """Least-squares projective map; four or more point pairs."""
    su = max(max(p) for p in source)
    sx = max(max(abs(c) for c in p) for p in target) or 1
    ata = [[0.0] * 9 for _ in range(8)]
    for (u, v), (x, y) in zip(source, target):
        u, v, x, y = u / su, v / su, x / sx, y / sx
        for row in ((u, v, 1, 0, 0, 0, -u * x, -v * x, x), (0, 0, 0, u, v, 1, -u * y, -v * y, y)):
            for i in range(8):
                if row[i]:
                    for j in range(9):
                        ata[i][j] += row[i] * row[j]
    for i in range(8):
        pivot = max(range(i, 8), key=lambda r: abs(ata[r][i]))
        if abs(ata[pivot][i]) < 1e-12:
            return None
        ata[i], ata[pivot] = ata[pivot], ata[i]
        for r in range(8):
            if r != i:
                f = ata[r][i] / ata[i][i]
                ata[r] = [a - f * b for a, b in zip(ata[r], ata[i])]
    a, b, c, d, e, f, g, k = (ata[i][8] / ata[i][i] for i in range(8))
    return (a * sx / su, b * sx / su, c * sx, d * sx / su, e * sx / su, f * sx, g / su, k / su)


def _project(hm, u, v):
    d = hm[6] * u + hm[7] * v + 1
    if d < 1e-6:
        return -1.0, -1.0
    return (hm[0] * u + hm[1] * v + hm[2]) / d, (hm[3] * u + hm[4] * v + hm[5]) / d


def _local_axes(hm, u, v):
    """A point in the image, with the steps of one module right and down."""
    x, y = _project(hm, u, v)
    right, down = _project(hm, u + 1, v), _project(hm, u, v + 1)
    return x, y, (right[0] - x, right[1] - y), (down[0] - x, down[1] - y)


class _Locator:
    """Reads one candidate symbol given its three finder patterns."""

    def __init__(self, bits, w, h, trio):
        self.bits, self.w, self.h = bits, w, h
        self.a, self.b, self.c = (p[:2] for p in trio)
        self.fallback = trio[0][2]

    def pixel(self, x, y):
        if 0 <= x < self.w and 0 <= y < self.h:
            return self.bits[int(y) * self.w + int(x)]
        return 0

    def module_vector(self, at, start, end):
        """One-module step at a finder, along the direction start -> end."""
        dx, dy = end[0] - start[0], end[1] - start[1]
        norm = math.hypot(dx, dy)
        dx, dy = dx / norm, dy / norm
        lengths = []
        for sign in (1, -1):
            state, changes, t = 1, 0, 0.0
            while t < 12 * self.fallback:
                t += 0.5
                value = self.pixel(at[0] + sign * dx * t, at[1] + sign * dy * t)
                if value != state:
                    state, changes = value, changes + 1
                    if changes == 3:  # outer edge, 3.5 modules from the centre
                        lengths.append(t / 3.5)
                        break
        unit = sum(lengths) / len(lengths) if lengths else self.fallback
        return dx * unit, dy * unit

    def dimensions(self):
        """Likely symbol sizes, from the timing patterns and from distances."""
        a, b, c = self.a, self.b, self.c
        guesses = []
        for far, side in ((b, c), (c, b)):
            along0, along1 = self.module_vector(a, a, far), self.module_vector(far, a, far)
            down0, down1 = self.module_vector(a, a, side), self.module_vector(far, a, side)
            p = [a[i] + 3 * along0[i] + 3 * down0[i] for i in (0, 1)]
            q = [far[i] - 3 * along1[i] + 3 * down1[i] for i in (0, 1)]
            steps = int(math.dist(p, q) * 2) + 1
            line = [self.pixel(p[0] + (q[0] - p[0]) * i / steps, p[1] + (q[1] - p[1]) * i / steps)
                    for i in range(steps + 1)]
            guesses.append(sum(x != y for x, y in zip(line, line[1:])) + 13)
            unit = math.sqrt(math.hypot(*along0) * math.hypot(*along1))
            guesses.append(math.dist(a, far) / unit + 7)
        versions = [max(1, min(40, round((g - 17) / 4))) for g in guesses]
        ordered = sorted(set(versions), key=lambda v: -versions.count(v))
        for delta in (1, -1, 2, -2):
            ordered += [v + delta for v in versions if 1 <= v + delta <= 40]
        return list(dict.fromkeys(ordered))

    def far_corner(self):
        """Where a fourth finder would be, allowing for perspective.

        The apparent area of a module falls with the cube of its depth, and
        depth varies linearly over the symbol.
        """
        a, b, c = self.a, self.b, self.c
        depth = []
        for p in (a, b, c):
            u, v = self.module_vector(p, a, b), self.module_vector(p, a, c)
            depth.append(abs(u[0] * v[1] - u[1] * v[0]) ** (-1 / 3))
        za, zb, zc = depth
        zd = max(zb + zc - za, 0.3 * za)
        return tuple((zb * b[i] + zc * c[i] - za * a[i]) / zd for i in (0, 1))

    def alignment_score(self, x, y, ux, uy, vx, vy):
        pixel = self.pixel
        if not pixel(x, y) or pixel(x + ux, y + uy) or pixel(x - ux, y - uy):
            return 0
        score = 0
        for j in (-2, -1, 0, 1, 2):
            for i in (-2, -1, 0, 1, 2):
                dark = max(abs(i), abs(j)) != 1
                score += pixel(x + i * ux + j * vx, y + i * uy + j * vy) == dark
        return score

    def search_alignment(self, x, y, u, v, radius, step):
        """Positions resembling an alignment pattern near (x, y), best first."""
        hits = []
        n = int(radius / step)
        for j in range(-n, n + 1):
            for i in range(-n, n + 1):
                px = x + (i * u[0] + j * v[0]) * step
                py = y + (i * u[1] + j * v[1]) * step
                score = self.alignment_score(px, py, *u, *v)
                if score >= 21:
                    hits.append((score, i * i + j * j, px, py))
        hits.sort(key=lambda t: (-t[0], t[1]))
        reach = 1.2 * max(math.hypot(*u), math.hypot(*v))
        peaks = []
        while hits and len(peaks) < 6:
            top = hits[0]
            near = [t for t in hits if math.dist(t[2:], top[2:]) < reach]
            best = [t for t in near if t[0] == top[0]]
            peaks.append((sum(t[2] for t in best) / len(best),
                          sum(t[3] for t in best) / len(best)))
            hits = [t for t in hits if math.dist(t[2:], top[2:]) >= reach]
        return peaks

    def timing_score(self, hm, dim):
        """How well the alternating timing patterns match; about 0.5 by chance."""
        good = 0
        for i in range(8, dim - 8):
            good += self.pixel(*_project(hm, i + 0.5, 6.5)) == 1 - i % 2
            good += self.pixel(*_project(hm, 6.5, i + 0.5)) == 1 - i % 2
        return good / (2 * (dim - 16))

    def sample(self, hm, dim):
        pixel = self.pixel
        matrix = []
        for y in range(dim):
            row = []
            for x in range(dim):
                votes = 0
                for dx, dy in ((0.5, 0.5), (0.3, 0.5), (0.7, 0.5), (0.5, 0.3), (0.5, 0.7)):
                    votes += pixel(*_project(hm, x + dx, y + dy))
                row.append(1 if votes >= 3 else 0)
            matrix.append(row)
        return matrix

    def read(self):
        for version in self.dimensions():
            text = self.read_version(version)
            if text:
                return text
        return None

    def read_version(self, version):
        dim = 17 + 4 * version
        a, b, c = self.a, self.b, self.c
        source = [(3.5, 3.5), (dim - 3.5, 3.5), (3.5, dim - 3.5)]
        target = [a, b, c]
        options = []
        for corner in (self.far_corner(), (b[0] + c[0] - a[0], b[1] + c[1] - a[1])):
            options.append(((dim - 3.5, dim - 3.5), corner))
            hm = _homography(source + [options[-1][0]], target + [corner])
            if version > 1 and hm:
                at = dim - 6.5
                radius = max(4, dim * 0.1)
                peaks = self.search_alignment(*_local_axes(hm, at, at), radius, 0.5)
                options += [((at, at), p) for p in peaks]
        options.sort(key=lambda option: option[0][0] == dim - 3.5)  # guesses go last
        for src, dst in options:
            hm = _homography(source + [src], target + [dst])
            if not hm:
                continue
            if self.timing_score(hm, dim) < 0.65:
                continue
            hm = self.refine(hm, version, source, target)
            if self.timing_score(hm, dim) < 0.75:
                continue
            matrix = self.sample(hm, dim)
            # The transposed matrix covers mirrored pictures.
            text = decode_matrix(matrix) or decode_matrix([list(r) for r in zip(*matrix)])
            if text:
                return text
        return None

    def refine(self, hm, version, source, target):
        """Refit the projection using every alignment pattern that can be found."""
        centers = alignment_centers(version)
        if len(centers) < 2:
            return hm
        for radius in (2, 1):
            src, dst = list(source), list(target)
            for cx, cy in centers:
                cx, cy = cx + 0.5, cy + 0.5
                peaks = self.search_alignment(*_local_axes(hm, cx, cy), radius, 0.25)
                if peaks:
                    src.append((cx, cy))
                    dst.append(peaks[0])
            if len(src) < 5:
                return hm
            hm = _homography(src, dst) or hm
        return hm


def scan_pixels(data, w, h, deadline=math.inf):
    """Return the text of every QR code found in a grayscale image."""
    invert = bytes(range(255, -1, -1))
    for pixels in (data, data.translate(invert)):
        for binarize in (_binarize_global, _binarize_local):
            bits = binarize(pixels, w, h)
            texts, used = [], set()
            for trio in _triples(_find_finders(bits, w, h)):
                if time.monotonic() > deadline:
                    return texts
                if used.intersection(trio):
                    continue
                text = _Locator(bits, w, h, trio).read()
                if text:
                    texts.append(text)
                    used.update(trio)
            if texts:
                return texts
    return []


SCAN_SECONDS = 15  # per image resolution


def read_qr_codes(data):
    try:
        for image in image_versions(data):
            # Keeps a hopeless picture from being searched for minutes.
            texts = scan_pixels(*image, time.monotonic() + SCAN_SECONDS)
            if texts:
                return texts
    except (struct.error, zlib.error, IndexError, ValueError, TypeError, OverflowError):
        raise OtpError("the image file is corrupted") from None
    raise OtpError("no readable QR code found; crop the image closer to the code, "
                   "or retake it sharp and straight-on")


def extract_texts(data):
    """Texts holding otpauth URIs, from the bytes of an image or of a text file."""
    if not data:
        raise OtpError("the file is empty")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = ""
    texts = [text] if URI_RE.search(text) else read_qr_codes(data)
    texts = [t for t in texts if URI_RE.search(t)]
    if not texts:
        raise OtpError("found a QR code, but it holds no authenticator account")
    return texts


def read_file(path):
    limit = 64 << 20
    try:
        if path == "-":
            data = sys.stdin.buffer.read(limit + 1)
        else:
            with open(path, "rb") as fh:
                data = fh.read(limit + 1)
    except OSError as exc:
        raise OtpError("cannot read the file: %s" % exc) from None
    if len(data) > limit:
        raise OtpError("the file is too large")
    return data


# ======================================================================
# Terminal user interface (ANSI escapes; curses does not exist on Windows)
# ======================================================================

def char_width(c):
    if unicodedata.combining(c):
        return 0
    return 2 if unicodedata.east_asian_width(c) in "WF" else 1


def fit(text, width):
    """Cut or pad text to exactly `width` terminal columns."""
    total = sum(map(char_width, text))
    if total > width:
        out, total = "", 0
        for c in text:
            if total + char_width(c) > width - 1:
                break
            out += c
            total += char_width(c)
        text = out + "…" if width > 0 else ""
        total += 1
    return text + " " * (width - total)


def copy_to_clipboard(text):
    """Use the system clipboard tool; return False if there is none."""
    commands = []
    if WINDOWS:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        commands = [[os.path.join(root, "System32", "clip.exe")]]
    elif sys.platform == "darwin":
        commands = [["/usr/bin/pbcopy"]]
    else:
        if os.environ.get("WAYLAND_DISPLAY"):
            commands.append(["wl-copy"])
        if os.environ.get("DISPLAY"):
            commands += [["xclip", "-selection", "clipboard"], ["xsel", "-ib"]]
    for command in commands:
        if shutil.which(command[0]):
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(command, input=text.encode("ascii"), timeout=3, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
    return False


class Terminal:
    """Raw keyboard input and the alternate screen, restored on exit."""

    ESCAPES = {"[A": "up", "OA": "up", "[B": "down", "OB": "down", "[5~": "pgup",
               "[6~": "pgdn", "[H": "home", "OH": "home", "[1~": "home", "[F": "end",
               "OF": "end", "[4~": "end"}
    CONTROL = {"\r": "enter", "\n": "enter", "\x1b": "esc", "\x7f": "backspace",
               "\x08": "backspace", "\x03": "quit", "\x15": "clear"}

    # Button events with SGR coordinates. Not on Windows: msvcrt cannot read them.
    MOUSE_ON, MOUSE_OFF = "\x1b[?1000h\x1b[?1006h", "\x1b[?1006l\x1b[?1000l"
    MOUSE = re.compile(r"\x1b\[<(\d+);(\d+);(\d+)([Mm])")

    def __enter__(self):
        if WINDOWS:
            kernel32 = ctypes.windll.kernel32
            self.handle = ctypes.c_void_p(kernel32.GetStdHandle(-11))
            self.mode = ctypes.c_uint32()
            kernel32.GetConsoleMode(self.handle, ctypes.byref(self.mode))
            kernel32.SetConsoleMode(self.handle, self.mode.value | 4)  # ANSI sequences
        else:
            self.fd = sys.stdin.fileno()
            self.saved = termios.tcgetattr(self.fd)
            mode = termios.tcgetattr(self.fd)
            mode[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
            mode[0] &= ~(termios.ICRNL | termios.IXON)
            mode[6][termios.VMIN], mode[6][termios.VTIME] = 1, 0
            termios.tcsetattr(self.fd, termios.TCSADRAIN, mode)
            self.decoder = codecs.getincrementaldecoder("utf-8")("ignore")
            self.partial = ""
        # The alternate screen keeps codes out of the scrollback buffer.
        self.write("\x1b[?1049h\x1b[?25l" + ("" if WINDOWS else self.MOUSE_ON))
        return self

    def __exit__(self, *exc):
        self.write(("" if WINDOWS else self.MOUSE_OFF) + "\x1b[0m\x1b[H\x1b[2J\x1b[?25h\x1b[?1049l")
        if WINDOWS:
            ctypes.windll.kernel32.SetConsoleMode(self.handle, self.mode)
        else:
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, self.saved)

    @staticmethod
    def write(text):
        sys.stdout.write(text)
        sys.stdout.flush()

    def keys(self, timeout):
        """Keys pressed within `timeout` seconds: names, or single characters.

        A left click is reported as "click:ROW", the wheel as "up" and "down".
        """
        if WINDOWS:
            return self._windows_keys(timeout)
        if not select.select([self.fd], [], [], timeout)[0]:
            return []
        data = os.read(self.fd, 4096)
        if not data:
            return ["quit"]  # terminal closed
        text, out = self.partial + self.decoder.decode(data), []
        # Hold back a sequence cut in half, or its tail would act as key presses.
        cut = re.search(r"\x1b\[<?[0-9;]*$", text)
        self.partial = cut.group() if cut else ""
        text = text[:len(text) - len(self.partial)]
        while text:
            mouse = self.MOUSE.match(text)
            if mouse:
                button, _, row, action = mouse.groups()
                if action == "M":  # pressed, rather than released
                    out.append({"0": "click:" + row, "64": "up", "65": "down"}.get(button, ""))
                text = text[mouse.end():]
                continue
            match = re.match(r"\x1b(\[[0-9;]*[A-Za-z~]|O[A-Z])", text)
            if match:
                out.append(self.ESCAPES.get(match.group(1), ""))
                text = text[match.end():]
            else:
                out.append(self.CONTROL.get(text[0], text[0]))
                text = text[1:]
        return out

    def _windows_keys(self, timeout):
        deadline = time.monotonic() + timeout
        while not msvcrt.kbhit():
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.02)
        out = []
        while msvcrt.kbhit():
            c = msvcrt.getwch()
            # An arrow key is this prefix plus a code; alone, \xe0 is the letter à.
            if c == "\x00" or (c == "\xe0" and msvcrt.kbhit()):
                out.append({"H": "up", "P": "down", "I": "pgup", "Q": "pgdn",
                            "G": "home", "O": "end"}.get(msvcrt.getwch(), ""))
            else:
                out.append(self.CONTROL.get(c, c))
        return out


class Locked(Exception):
    pass


class Quit(Exception):
    pass


class Tui:
    def __init__(self, vault, terminal, timeout):
        self.vault, self.term, self.timeout = vault, terminal, timeout
        self.selected = self.top = self.visible = 0
        self.query = self.status = ""
        self.hidden = False
        self.shown = {}  # last generated code of counter-based accounts
        self.frame = None
        self.pending = []
        self.color = not os.environ.get("NO_COLOR")
        self.touch()

    def touch(self):
        self.active = time.monotonic(), time.time()

    def read_key(self, wait=0.25):
        """The next key, or "" if none arrives in time.

        Keys that arrive together (a paste) are queued, so whatever a prompt
        does not consume is never lost or mistaken for something else.
        """
        if not self.pending:
            self.pending = self.poll(wait)
        return self.pending.pop(0) if self.pending else ""

    def poll(self, wait):
        keys = self.term.keys(wait)
        # Wall-clock time also counts while the computer is suspended. Checked
        # before accepting keys, so waking the machine does not skip the lock.
        idle = max(time.monotonic() - self.active[0], time.time() - self.active[1])
        if self.timeout and idle > self.timeout:
            raise Locked
        if keys:
            self.touch()
        if "quit" in keys:
            raise Quit
        return keys

    def rows(self):
        q = self.query.lower()
        return sorted((e for e in self.vault.entries if q in label(e).lower()),
                      key=lambda e: label(e).lower())

    def style(self, code, text):
        return "\x1b[%sm%s\x1b[0m" % (code, text) if self.color or code == "7" else text

    def draw(self, prompt=None):
        size = shutil.get_terminal_size()
        width, height = max(20, size.columns - 1), max(6, size.lines)
        rows = self.rows()
        self.selected = max(0, min(self.selected, len(rows) - 1))
        status = [""]
        if prompt is None and self.status:
            status = textwrap.wrap(self.status, width - 2)[:max(1, min(3, height - 6))]
        room = height - 4 - len(status)
        self.top = max(0, min(self.top, self.selected, len(rows) - room))
        self.top = max(self.top, self.selected - room + 1)
        title = " OTP Generator   %d account%s" % (len(rows), "" if len(rows) == 1 else "s")
        if self.query:
            title += "   filter: " + self.query
        lines = [self.style("1", fit(title, width)), self.style("2", "─" * width)]
        self.visible = len(rows[self.top:self.top + room])
        now = time.time()
        for i, entry in enumerate(rows[self.top:self.top + room], self.top):
            urgent = False
            if entry["type"] == "totp":
                left = entry["period"] - int(now) % entry["period"]
                code, urgent = totp(entry, now), left <= 5
                done = round(8 * left / entry["period"])
                tail = "%s%s %3ds" % ("━" * done, "·" * (8 - done), left)
            else:
                code = self.shown.get(label(entry), "-" * entry["digits"])
                tail = "counter".ljust(13)
            if self.hidden:
                code = "•" * len(code)
            half = len(code) // 2
            code = ("%s %s" % (code[:half], code[half:])).rjust(11)
            if width < 50:
                tail = tail[-4:]
            name = fit(("› " if i == self.selected else "  ") + label(entry),
                       max(4, width - len(code) - len(tail) - 4))
            if i == self.selected:
                lines.append(self.style("7", fit("%s %s  %s" % (name, code, tail), width)))
            else:
                lines.append("%s %s  %s" % (name, self.style("1;31" if urgent else "1;32", code),
                                            self.style("31" if urgent else "2", tail)))
        if not rows:
            lines.append(fit("  No match. Press Esc to clear the filter." if self.query else
                             "  No accounts yet. Press i to import a QR image, a to add a key.",
                             width))
        lines += [""] * (height - 2 - len(status) - len(lines))
        lines.append(self.style("2", "─" * width))
        if prompt is None:
            lines += [fit(" " + line, width) for line in status]
            lines.append(self.style("2", fit(
                (" Enter" if WINDOWS else " Enter/click") + " copy  / filter  a add  i import  r rename  d delete  "
                "h hide  l lock  q quit", width)))
        else:
            question, text = prompt
            space = max(5, width - len(question) - 3)
            lines.append(fit(" " + question + " " + text[-space:] + "▏", width))
            lines.append(self.style("2", fit(" Enter confirm   Esc cancel", width)))
        frame = "\x1b[H" + "\x1b[K\r\n".join(lines[:height]) + "\x1b[K\x1b[J"
        if frame != self.frame:
            self.frame = frame
            self.term.write(frame)

    def ask(self, question, text="", secret=False):
        """One-line input; None if cancelled."""
        while True:
            if not self.pending:
                self.draw((question, "•" * len(text) if secret else text))
            key = self.read_key()
            if key == "enter":
                return text.strip()
            if key == "esc":
                return None
            if key == "backspace":
                text = text[:-1]
            elif key == "clear":
                text = ""
            elif len(key) == 1 and key.isprintable():
                text += key

    def run(self):
        while True:
            self.draw()
            key = self.read_key()
            if not key:
                continue
            self.status = ""
            try:
                self.handle(key)
            except VaultChanged:
                raise Locked from None
            except (OtpError, OSError) as exc:
                self.status = "Error: " + clean(exc, 300)
                self.pending.clear()  # do not run the rest of a failed paste

    def handle(self, key):
        rows = self.rows()
        page = max(1, shutil.get_terminal_size().lines - 6)
        moves = {"up": -1, "k": -1, "down": 1, "j": 1, "pgup": -page, "pgdn": page,
                 "home": -len(rows), "end": len(rows)}
        current = rows[self.selected] if self.selected < len(rows) else None
        if key in moves:
            self.selected = max(0, min(len(rows) - 1, self.selected + moves[key]))
        elif key.startswith("click:"):
            line = int(key[6:]) - 3  # below the title and the rule
            if 0 <= line < self.visible:
                again = self.selected == self.top + line
                self.selected = self.top + line
                entry = rows[self.selected]
                # A counter code is used up when shown, so one stray click only selects.
                if entry["type"] == "totp" or again:
                    self.copy(entry)
                else:
                    self.status = "Click again to generate the next code"
        elif key == "q":
            raise Quit
        elif key == "l":
            raise Locked
        elif key == "h":
            self.hidden = not self.hidden
        elif key == "/":
            self.query = self.ask("Filter:", self.query) or ""
            self.selected = 0
        elif key == "esc":
            self.query = ""
        elif key == "a":
            self.add()
        elif key == "i":
            self.import_file()
        elif current and key in ("enter", "c"):
            self.copy(current)
        elif current and key == "d":
            answer = self.ask("Delete %s for good? Type yes:" % label(current))
            if answer and answer.lower() == "yes":
                self.vault.remove(label(current))
                self.status = "Deleted %s" % label(current)
        elif current and key == "r":
            answer = self.ask("New name (issuer:account):", label(current))
            if answer and answer != label(current):
                self.status = "Renamed to %s" % label(self.vault.rename(label(current), answer))

    def copy(self, entry):
        if entry["type"] == "hotp":
            code = self.shown[label(entry)] = self.vault.next_hotp(label(entry))
        else:
            code = totp(entry)
        if copy_to_clipboard(code):
            self.status = "Copied the code for %s" % label(entry)
        else:  # OSC 52 asks the terminal itself to copy; it also works over SSH
            self.term.write("\x1b]52;c;%s\a" % base64.b64encode(code.encode()).decode())
            self.status = ("Sent the code to the terminal clipboard (if nothing pastes, "
                           "install wl-clipboard or xclip)")

    def add(self):
        text = self.ask("Secret key or otpauth:// URI:", secret=True)
        if not text:
            return
        if URI_RE.match(text):
            entries, notes = parse_uris([text])
        else:
            normalize_secret(text)  # complain before asking for the name
            name = self.ask("Name (issuer:account):")
            if not name:
                return
            issuer, name = split_label(name)
            entries, notes = [make_entry(text, issuer, name)], []
        self.save(entries, notes)

    def import_file(self):
        path = self.ask("Image file:")
        if not path:
            return
        self.status = "Reading the image, this can take a few seconds..."
        self.draw()
        path = os.path.expanduser(path.strip("'\""))
        entries, notes = parse_uris(extract_texts(read_file(path)))
        self.touch()
        self.save(entries, notes, "The image still holds your secrets: delete it.")

    def save(self, entries, notes, reminder=""):
        added = self.vault.add(entries)
        parts = ["Added %d of %d." % (len(added), len(entries))]
        self.status = " ".join(parts + [n[0].upper() + n[1:] + "." for n in notes] + [reminder])


def run_tui(path, timeout):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise OtpError("the interactive mode needs a terminal; try 'otp.py code NAME'")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8" if WINDOWS else None, errors="replace")
    if not os.path.exists(path):
        vault = create_vault(path, Passwords(False))
    else:
        vault = None
    while True:
        while vault is None:
            try:
                vault = Vault.open(path, Passwords(False).ask("Password: "))
            except WrongPassword as exc:
                print("error: %s" % exc, file=sys.stderr)
        try:
            with Terminal() as terminal:
                Tui(vault, terminal, timeout).run()
        except Locked:
            vault = None  # drops the key and the decrypted accounts
            print("Locked.")
        except Quit:
            return


# ======================================================================
# Command line
# ======================================================================

class Passwords:
    """Reads passwords from the terminal, or line by line from standard input."""

    def __init__(self, from_stdin):
        self.from_stdin = from_stdin

    def ask(self, prompt):
        if self.from_stdin:
            line = sys.stdin.readline()
            if not line:
                raise OtpError("expected another line on standard input")
            return line.rstrip("\r\n")
        with warnings.catch_warnings():
            # Refuse to continue rather than echo a secret on the screen.
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                return getpass.getpass(prompt)
            except getpass.GetPassWarning:
                raise OtpError("no terminal to read the password from; "
                               "use --password-stdin") from None

    def ask_new(self):
        password = self.ask("New vault password: ")
        if len(password) < MIN_PASSWORD:
            raise OtpError("the password needs at least %d characters" % MIN_PASSWORD)
        if not self.from_stdin and self.ask("Repeat the password: ") != password:
            raise OtpError("the passwords do not match")
        return password


def create_vault(path, passwords):
    print("Creating a new vault at %s\n"
          "A long passphrase is the best protection. It cannot be recovered if lost." % path,
          file=sys.stderr)
    return Vault.create(path, passwords.ask_new())


def open_vault(path, passwords, create=False):
    if not os.path.exists(path):
        if create:
            return create_vault(path, passwords)
        raise OtpError("there is no vault at %s; add an account first" % path)
    return Vault.open(path, passwords.ask("Password: "))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="otp.py", description="Encrypted one-time password (2FA) generator. "
        "Run without a command for the interactive interface.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--vault", metavar="FILE", default=default_vault_path(),
                        help="vault file (default: $OTP_VAULT or %(default)s)")
    parser.add_argument("--password-stdin", action="store_true",
                        help="read the password from the first line of standard input")
    parser.add_argument("--lock-after", metavar="SECONDS", type=int, default=120,
                        help="lock the interactive interface when idle (default: 120, 0 = never)")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p = sub.add_parser("code", help="print only the current code of an account")
    p.add_argument("name", help="account name, or any unique part of it")

    sub.add_parser("list", help="list account names")

    p = sub.add_parser("add", help="add a secret key or otpauth URI, typed at a hidden prompt")
    p.add_argument("label", nargs="?", metavar="ISSUER:ACCOUNT",
                   help="name of the account (not needed for an otpauth URI)")
    p.add_argument("--stdin", action="store_true",
                   help="read the secret from standard input instead of the prompt")
    p.add_argument("--algorithm", default="SHA1", type=str.upper, choices=ALGORITHMS)
    p.add_argument("--digits", type=int, default=6)
    p.add_argument("--period", type=int, default=30)
    p.add_argument("--hotp", action="store_true", help="counter-based instead of time-based")
    p.add_argument("--counter", type=int, default=0)

    p = sub.add_parser("import", help="import QR code images or text files with otpauth URIs")
    p.add_argument("files", nargs="+", metavar="FILE", help="PNG, JPEG or text; - for stdin")

    p = sub.add_parser("rename", help="rename an account")
    p.add_argument("name")
    p.add_argument("new", metavar="ISSUER:ACCOUNT")

    p = sub.add_parser("remove", help="delete an account")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    sub.add_parser("passwd", help="change the vault password")
    return parser


def run_command(args):
    path, passwords = args.vault, Passwords(args.password_stdin)

    if args.command is None:
        if args.password_stdin:
            raise OtpError("--password-stdin needs a command")
        run_tui(path, args.lock_after)

    elif args.command == "code":
        vault = open_vault(path, passwords)
        entry = find_entry(vault.entries, args.name)
        print(vault.next_hotp(label(entry)) if entry["type"] == "hotp" else totp(entry))

    elif args.command == "list":
        for name in sorted(map(label, open_vault(path, passwords).entries), key=str.lower):
            print(name)

    elif args.command == "add":
        password_first = args.password_stdin and args.stdin
        vault = open_vault(path, passwords, create=True) if password_first else None
        secret = Passwords(args.stdin).ask("Secret key or otpauth:// URI (hidden): ").strip()
        if URI_RE.match(secret):
            entries, notes = parse_uris([secret])
        else:
            issuer, name = split_label(args.label or "")
            entries, notes = [make_entry(secret, issuer, name, "hotp" if args.hotp else "totp",
                                         args.algorithm, args.digits, args.period,
                                         args.counter)], []
        report(vault or open_vault(path, passwords, create=True), entries, notes)

    elif args.command == "import":
        if args.password_stdin and "-" in args.files:
            raise OtpError("standard input cannot supply both the password and the file")
        texts = []
        for name in args.files:
            print("Reading %s ..." % clean(name, 300), file=sys.stderr)
            try:
                texts += extract_texts(read_file(name))
            except OtpError as exc:
                raise OtpError("%s: %s" % (clean(name, 300), exc)) from None
        # Parsed together, so that a multi-part export is recognised as complete.
        entries, notes = parse_uris(texts)
        report(open_vault(path, passwords, create=True), entries, notes)
        print("The imported files still hold your secrets unencrypted: delete them, "
              "also from the trash and cloud backups.", file=sys.stderr)

    elif args.command == "rename":
        vault = open_vault(path, passwords)
        print("Renamed to %s" % label(vault.rename(args.name, args.new)), file=sys.stderr)

    elif args.command == "remove":
        vault = open_vault(path, passwords)
        name = label(find_entry(vault.entries, args.name))
        if not args.yes:
            if args.password_stdin:
                raise OtpError("add --yes to delete without confirmation")
            if input("Delete %s for good? Type yes: " % name).strip().lower() != "yes":
                raise OtpError("nothing deleted")
        vault.remove(name)
        print("Deleted %s" % name, file=sys.stderr)

    elif args.command == "passwd":
        vault = open_vault(path, passwords)
        vault.change_password(passwords.ask_new())
        print("Password changed. Old copies of the vault still open with the old password.",
              file=sys.stderr)


def report(vault, entries, notes):
    added = vault.add(entries)
    for entry in added:
        print("Added %s" % label(entry), file=sys.stderr)
    if len(added) < len(entries):
        print("Already present: %d" % (len(entries) - len(added)), file=sys.stderr)
    for note in notes:
        print("Warning: %s" % note, file=sys.stderr)


def main(argv=None):
    if not WINDOWS:
        with contextlib.suppress(ImportError, OSError, ValueError):
            import resource  # a crash must not write secrets to a core dump
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, lambda number, frame: sys.exit(128 + number))
    for stream in (sys.stdout, sys.stderr):  # consoles lacking some characters
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        run_command(args)
    except (OtpError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print(file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
