"""Run with: python3 -m unittest discover tests   (no dependencies)"""
import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import otp  # noqa: E402

SECRET = base64.b32encode(b"12345678901234567890").decode()
PASSWORD = "correct horse"


def fixture(name):
    with open(os.path.join(HERE, name), "rb") as fh:
        return fh.read()


class Crypto(unittest.TestCase):
    def test_rfc8439_aead_vector(self):  # RFC 8439, section 2.8.2
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        text = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
                b"only one tip for the future, sunscreen would be it.")
        sealed = otp.aead_encrypt(key, nonce, text, aad)
        self.assertEqual(sealed[:16].hex(), "d31a8d34648e60db7b86afbc53ef7ec2")
        self.assertEqual(sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(otp.aead_decrypt(key, nonce, sealed, aad), text)
        self.assertIsNone(otp.aead_decrypt(key, nonce, sealed, aad + b"x"))
        self.assertIsNone(otp.aead_decrypt(key, nonce, b"\0" + sealed[1:], aad))


class Codes(unittest.TestCase):
    def test_rfc4226_hotp(self):
        e = otp.make_entry(SECRET, "", "x", "hotp")
        self.assertEqual([otp.hotp(e, i) for i in range(4)],
                         ["755224", "287082", "359152", "969429"])

    def test_rfc6238_totp(self):
        for algorithm, size, expected in (("SHA1", 20, "94287082"), ("SHA256", 32, "46119246"),
                                          ("SHA512", 64, "90693936")):
            secret = base64.b32encode((b"1234567890" * 7)[:size]).decode()
            e = otp.make_entry(secret, "", "x", algorithm=algorithm, digits=8)
            self.assertEqual(otp.totp(e, 59), expected)

    def test_uri(self):
        e = otp.parse_otpauth("otpauth://totp/Big%20Corp:me%40x.org?secret=" + SECRET.lower() +
                              "&issuer=Big%20Corp&digits=8&period=60&algorithm=SHA256")
        self.assertEqual((otp.label(e), e["digits"], e["period"], e["algorithm"]),
                         ("Big Corp:me@x.org", 8, 60, "SHA256"))

    def test_rejects_bad_input(self):
        for kwargs in ({"secret": "not base32!"}, {"secret": ""}, {"digits": 99}, {"period": 0},
                       {"algorithm": "ROT13"}, {"type": "steam"}, {"name": ""}):
            with self.assertRaises(otp.OtpError):
                otp.make_entry(**dict({"secret": SECRET, "name": "x"}, **kwargs))

    def test_names_cannot_carry_terminal_escapes(self):
        e = otp.make_entry(SECRET, "", "a\x1b[2J\x07\u202eb\n")
        self.assertEqual(e["name"], "a[2Jb")


class Import(unittest.TestCase):
    def test_google_export_images(self):
        texts = otp.extract_texts(fixture("export-1.png"))
        _, notes = otp.parse_uris(texts)
        self.assertIn("2 QR codes", notes[0])
        entries, notes = otp.parse_uris(texts + otp.extract_texts(fixture("export-2.jpg")))
        self.assertEqual([otp.label(e) for e in entries], ["Test:alice", "Test:bob", "Test:carol"])
        self.assertEqual(otp.totp(entries[0], 59), "94287082")
        self.assertEqual(notes, [])

    def test_corrupt_images_fail_cleanly(self):
        for name in ("export-1.png", "export-2.jpg"):
            data = fixture(name)
            for bad in (data[:len(data) // 3], data[:40], data[:20] + b"\xff" * 400):
                with self.assertRaises(otp.OtpError):
                    otp.extract_texts(bad)


class VaultFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "vault.json")
        fast = mock.patch.object(otp, "new_kdf", lambda: {
            "name": "scrypt", "n": 1 << 14, "r": 8, "p": 1,
            "salt": base64.b64encode(os.urandom(16)).decode()})
        fast.start()
        self.addCleanup(fast.stop)
        self.vault = otp.Vault.create(self.path, PASSWORD)
        self.vault.add([otp.make_entry(SECRET, "Bank", "joe", "hotp")])

    def doc(self):
        with open(self.path) as fh:
            return json.load(fh)

    def test_round_trip_and_wrong_password(self):
        self.assertEqual(otp.Vault.open(self.path, PASSWORD).entries, self.vault.entries)
        with self.assertRaises(otp.WrongPassword):
            otp.Vault.open(self.path, "wrong")

    def test_nothing_readable_on_disk(self):
        with open(self.path) as fh:
            text = fh.read()
        self.assertNotIn(SECRET, text)
        self.assertNotIn("Bank", text)
        if os.name != "nt":
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_tampering_is_detected(self):
        for change in ({"nonce": base64.b64encode(bytes(12)).decode()},
                       {"kdf": dict(self.doc()["kdf"], n=1 << 15)}, {"ciphertext": "AAAA"}):
            original = self.doc()
            with open(self.path, "w") as fh:
                json.dump(dict(original, **change), fh)
            with self.assertRaises(otp.OtpError):
                otp.Vault.open(self.path, PASSWORD)
            with open(self.path, "w") as fh:
                json.dump(original, fh)

    def test_hostile_kdf_settings_are_refused(self):
        for change in ({"n": 1 << 40}, {"n": 2}, {"r": 1 << 20}, {"n": "x"}, {"salt": ""}):
            with self.assertRaises(otp.OtpError):
                otp.derive_key("x", dict(self.doc()["kdf"], **change))

    def test_nonce_is_fresh_for_every_save(self):
        before = self.doc()["nonce"]
        self.vault.update(lambda entries: None)
        self.assertNotEqual(before, self.doc()["nonce"])

    def test_hotp_counter_is_saved(self):
        self.assertEqual(self.vault.next_hotp("bank"), "755224")
        self.assertEqual(otp.Vault.open(self.path, PASSWORD).next_hotp("bank"), "287082")

    def test_two_open_copies_do_not_lose_changes(self):
        other = otp.Vault.open(self.path, PASSWORD)
        self.vault.add([otp.make_entry(SECRET, "", "one")])
        other.add([otp.make_entry(SECRET, "", "two")])
        self.assertEqual(len(otp.Vault.open(self.path, PASSWORD).entries), 3)

    def test_password_change(self):
        stale = otp.Vault.open(self.path, PASSWORD)
        self.vault.change_password("another password")
        with self.assertRaises(otp.WrongPassword):
            otp.Vault.open(self.path, PASSWORD)
        with self.assertRaises(otp.VaultChanged):
            stale.add([])
        self.assertEqual(len(otp.Vault.open(self.path, "another password").entries), 1)

    def test_reimport_adds_nothing(self):
        again = otp.make_entry(SECRET, "Bank", "joe", "hotp")
        self.assertEqual(self.vault.add([again]), [])


@unittest.skipIf(os.name == "nt", "mouse input is not available on Windows")
class Mouse(unittest.TestCase):
    def test_parsing(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        term = otp.Terminal()
        term.fd, term.partial = read, ""
        term.decoder = otp.codecs.getincrementaldecoder("utf-8")("ignore")

        def keys(data):
            os.write(write, data)
            return term.keys(1)
        self.assertEqual(keys(b"\x1b[<0;9;4M\x1b[<0;9;4mj"), ["click:4", "j"])
        self.assertEqual(keys(b"\x1b[<64;9;4M\x1b[<65;9;4M\x1b[<2;9;4M"), ["up", "down", ""])
        self.assertEqual(keys(b"\x1b[<0;1"), [])
        self.assertEqual(keys(b"2;13M\x1b[A\x1b"), ["click:13", "up", "esc"])

    def test_click_copies(self):
        entries = [otp.make_entry(SECRET, "", "a", "hotp"), otp.make_entry(SECRET, "", "b"),
                   otp.make_entry(SECRET, "", "c")]
        vault = mock.Mock(entries=entries)
        vault.next_hotp.return_value = "755224"
        ui = otp.Tui(vault, mock.Mock(), 0)
        with mock.patch.object(otp, "copy_to_clipboard", return_value=True) as copy:
            ui.draw()
            ui.handle("click:4")
            copy.assert_called_once_with(otp.totp(entries[1]))
            self.assertEqual(ui.selected, 1)
            for outside in ("click:1", "click:2", "click:6", "click:99"):
                ui.handle(outside)
            ui.handle("click:3")  # counter-based: the first click only selects
            self.assertEqual(copy.call_count, 1)
            ui.handle("click:3")
            copy.assert_called_with("755224")


if __name__ == "__main__":
    unittest.main()
