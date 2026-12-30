"""Automated tests for Charforge."""

import base64
import hashlib
import io
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import charforge


def decode_onion(address):
    """Decode a .onion address into its 35-byte Tor v3 payload."""
    hostname = address[: -len(".onion")]
    padded = hostname.upper() + "=" * (-len(hostname) % 8)
    return base64.b32decode(padded)


def tor_v3_checksum(public_key):
    """Compute the expected Tor v3 checksum for a public key."""
    return hashlib.sha3_256(b".onion checksum" + public_key + b"\x03").digest()[:2]


def assert_valid_v3_address(testcase, address):
    """Assert that address has the complete structural Tor v3 layout."""
    testcase.assertTrue(address.endswith(".onion"))
    hostname = address[: -len(".onion")]
    testcase.assertRegex(hostname, r"^[a-z2-7]{56}$")
    payload = decode_onion(address)
    testcase.assertEqual(len(payload), 35)
    testcase.assertEqual(len(payload[:32]), 32)
    testcase.assertEqual(payload[-1], 0x03)
    testcase.assertEqual(payload[32:34], tor_v3_checksum(payload[:32]))


class _TTY(io.StringIO):
    def isatty(self):
        return True


class TestOnionGenerator(unittest.TestCase):
    def test_hostname_length_and_suffix(self):
        address = charforge.generate_onion()
        self.assertTrue(address.endswith(".onion"))
        self.assertEqual(len(address[: -len(".onion")]), 56)

    def test_hostname_lowercase_base32(self):
        hostname = charforge.generate_onion()[: -len(".onion")]
        self.assertRegex(hostname, r"^[a-z2-7]{56}$")

    def test_decodes_to_35_bytes(self):
        payload = decode_onion(charforge.generate_onion())
        self.assertEqual(len(payload), 35)

    def test_version_byte(self):
        self.assertEqual(decode_onion(charforge.generate_onion())[-1], 0x03)

    def test_public_key_section_is_32_bytes(self):
        self.assertEqual(len(decode_onion(charforge.generate_onion())[:32]), 32)

    def test_checksum_matches_tor_v3_algorithm(self):
        payload = decode_onion(charforge.generate_onion())
        self.assertEqual(payload[32:34], tor_v3_checksum(payload[:32]))

    def test_multiple_generations_are_independent(self):
        addresses = {charforge.generate_onion() for _ in range(20)}
        self.assertEqual(len(addresses), 20)

    def test_full_structure(self):
        assert_valid_v3_address(self, charforge.generate_onion())


class TestRandomGenerator(unittest.TestCase):
    def test_returns_56_alphanumeric_characters(self):
        value = charforge.generate_random()
        self.assertEqual(len(value), 56)
        self.assertRegex(value, r"^[A-Za-z0-9]{56}$")

    def test_multiple_calls_fresh(self):
        values = {charforge.generate_random() for _ in range(20)}
        self.assertEqual(len(values), 20)

    def test_uses_secrets(self):
        with mock.patch.object(charforge.secrets, "choice", return_value="A") as choice:
            value = charforge.generate_random(10)
        self.assertEqual(value, "A" * 10)
        self.assertGreater(choice.call_count, 0)


class TestCustomGenerator(unittest.TestCase):
    def test_preserves_prefix_and_total_length(self):
        value = charforge.generate_custom("CHAR")
        self.assertTrue(value.startswith("CHAR"))
        self.assertEqual(len(value), 56)
        self.assertRegex(value, r"^CHAR[A-Za-z0-9]{52}$")

    def test_empty_prefix(self):
        value = charforge.generate_custom("")
        self.assertEqual(len(value), 56)
        self.assertRegex(value, r"^[A-Za-z0-9]{56}$")

    def test_exact_56_prefix(self):
        prefix = "Z" * 56
        self.assertEqual(charforge.generate_custom(prefix), prefix)

    def test_prefix_longer_than_56_raises(self):
        for prefix in ("A" * 57, "A" * 100):
            with self.assertRaises(ValueError) as context:
                charforge.generate_custom(prefix)
            self.assertIn("56", str(context.exception))

    def test_internal_spaces_preserved(self):
        value = charforge.generate_custom("AB CD")
        self.assertTrue(value.startswith("AB CD"))
        self.assertEqual(len(value), 56)


class TestMagnetGenerator(unittest.TestCase):
    def test_uri_prefix(self):
        self.assertTrue(charforge.generate_magnet().startswith("magnet:?xt=urn:btih:"))

    def test_infohash_length_and_hexadecimal(self):
        uri = charforge.generate_magnet()
        infohash = uri.split("btih:", 1)[1]
        self.assertEqual(len(infohash), 40)
        self.assertRegex(infohash, r"^[0-9a-fA-F]{40}$")

    def test_multiple_generations_fresh(self):
        uris = {charforge.generate_magnet() for _ in range(20)}
        self.assertEqual(len(uris), 20)


class TestClipboard(unittest.TestCase):
    def _fake_pyperclip(self, fail=False, copied=None):
        module = types.ModuleType("pyperclip")

        def copy(text):
            if fail:
                raise RuntimeError("pyperclip unavailable")
            if copied is not None:
                copied.append(text)

        module.copy = copy
        return module

    def test_pyperclip_success(self):
        copied = []
        fake = self._fake_pyperclip(copied=copied)
        with mock.patch.dict(sys.modules, {"pyperclip": fake}):
            self.assertTrue(charforge.copy_to_clipboard("hello"))
        self.assertEqual(copied, ["hello"])

    def test_pyperclip_success_skips_native_backends(self):
        fake = self._fake_pyperclip()
        with mock.patch.dict(sys.modules, {"pyperclip": fake}), \
                mock.patch("subprocess.run") as run:
            self.assertTrue(charforge.copy_to_clipboard("hello"))
        run.assert_not_called()

    def test_pyperclip_failure_falls_back_to_native(self):
        fake = self._fake_pyperclip(fail=True)
        with mock.patch.dict(sys.modules, {"pyperclip": fake}), \
                mock.patch.object(charforge.os, "name", "nt"), \
                mock.patch("subprocess.run",
                           return_value=subprocess.CompletedProcess(args=[], returncode=0)) as run:
            self.assertTrue(charforge.copy_to_clipboard("hello"))
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["input"], "hello")

    def test_native_failure_returns_false(self):
        with mock.patch.dict(sys.modules, {"pyperclip": None}), \
                mock.patch.object(charforge.os, "name", "nt"), \
                mock.patch("subprocess.run", side_effect=OSError("clipboard failed")) as run:
            self.assertFalse(charforge.copy_to_clipboard("hello"))
        run.assert_called_once()

    def test_missing_native_backend_returns_false(self):
        with mock.patch.dict(sys.modules, {"pyperclip": None}), \
                mock.patch.object(charforge.os, "name", "posix"), \
                mock.patch.object(charforge.sys, "platform", "linux"), \
                mock.patch.object(charforge.shutil, "which", return_value=None), \
                mock.patch("subprocess.run") as run:
            self.assertFalse(charforge.copy_to_clipboard("hello"))
        run.assert_not_called()

    def test_non_string_input_returns_false(self):
        with mock.patch.dict(sys.modules, {"pyperclip": None}), \
                mock.patch("subprocess.run") as run:
            self.assertFalse(charforge.copy_to_clipboard(None))
            self.assertFalse(charforge.copy_to_clipboard(b"bytes"))
        run.assert_not_called()

    def test_windows_clip_backend(self):
        with mock.patch.dict(sys.modules, {"pyperclip": None}), \
                mock.patch.object(charforge.os, "name", "nt"), \
                mock.patch("subprocess.run",
                           return_value=subprocess.CompletedProcess(args=[], returncode=0)) as run:
            self.assertTrue(charforge.copy_to_clipboard("hello"))
        self.assertEqual(run.call_args.args[0], ["clip"])

    def test_macos_pbcopy_backend(self):
        with mock.patch.dict(sys.modules, {"pyperclip": None}), \
                mock.patch.object(charforge.os, "name", "posix"), \
                mock.patch.object(charforge.sys, "platform", "darwin"), \
                mock.patch("subprocess.run",
                           return_value=subprocess.CompletedProcess(args=[], returncode=0)) as run:
            self.assertTrue(charforge.copy_to_clipboard("hello"))
        self.assertEqual(run.call_args.args[0], ["pbcopy"])

    def test_linux_wl_copy_backend(self):
        def which(command):
            return "/usr/bin/wl-copy" if command == "wl-copy" else None

        with mock.patch.dict(sys.modules, {"pyperclip": None}), \
                mock.patch.object(charforge.os, "name", "posix"), \
                mock.patch.object(charforge.sys, "platform", "linux"), \
                mock.patch.object(charforge.shutil, "which", side_effect=which), \
                mock.patch("subprocess.run",
                           return_value=subprocess.CompletedProcess(args=[], returncode=0)) as run:
            self.assertTrue(charforge.copy_to_clipboard("hello"))
        self.assertEqual(run.call_args.args[0], ["wl-copy"])


class TestHyperlinks(unittest.TestCase):
    def test_format_hyperlink_structure(self):
        link = charforge.format_hyperlink("https://abcdefgh.onion", "abcdefgh.onion")
        self.assertEqual(
            link,
            "\x1b]8;;https://abcdefgh.onion\x1b\\abcdefgh.onion\x1b]8;;\x1b\\",
        )

    def test_format_hyperlink_magnet_uri(self):
        uri = "magnet:?xt=urn:btih:" + "a" * 40
        link = charforge.format_hyperlink(uri, uri)
        self.assertTrue(link.startswith(f"\x1b]8;;{uri}\x1b\\"))
        self.assertTrue(link.endswith(f"{uri}\x1b]8;;\x1b\\"))

    def test_override_enables_hyperlinks_without_tty(self):
        with mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "1"}), \
                mock.patch.object(charforge.sys, "stdout", io.StringIO()):
            self.assertTrue(charforge.hyperlinks_supported())

    def test_override_disables_hyperlinks_on_tty(self):
        with mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "0"}), \
                mock.patch.object(charforge.sys, "stdout", _TTY()):
            self.assertFalse(charforge.hyperlinks_supported())

    def test_plain_fallback_when_terminal_does_not_support(self):
        output = io.StringIO()
        with mock.patch.object(charforge.sys, "stdout", output), \
                mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": ""}), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True):
            charforge.present_output("abcdefgh.onion", url="https://abcdefgh.onion")
        text = output.getvalue()
        self.assertNotIn("\x1b]8;;", text)
        self.assertIn("abcdefgh.onion", text)
        self.assertIn("Copied to clipboard!", text)

    def test_hyperlink_used_when_enabled(self):
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "1"}), \
                redirect_stdout(output), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True):
            charforge.present_output("abcdefgh.onion", url="https://abcdefgh.onion")
        self.assertIn(
            "\x1b]8;;https://abcdefgh.onion\x1b\\abcdefgh.onion\x1b]8;;\x1b\\",
            output.getvalue(),
        )

    def test_plain_output_when_no_url_even_if_enabled(self):
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "1"}), \
                redirect_stdout(output), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True):
            charforge.present_output("A" * 56)
        self.assertNotIn("\x1b]8;;", output.getvalue())
        self.assertIn("A" * 56, output.getvalue())


def _read_sequence(values):
    iterator = iter(values)

    def read(prompt):
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError

    return read


def _run_app(inputs, clipboard=True):
    output = io.StringIO()
    with mock.patch("builtins.input", side_effect=_read_sequence(inputs)), \
            mock.patch.object(charforge, "copy_to_clipboard", return_value=clipboard), \
            mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "0"}), \
            redirect_stdout(output):
        charforge.main()
    return output.getvalue()


class TestApplication(unittest.TestCase):
    def test_menu_options_are_present(self):
        output = io.StringIO()
        with redirect_stdout(output):
            charforge.menu()
        text = output.getvalue()
        for label in (
            "[1] Random characters",
            "[2] Random + .onion",
            "[3] Custom random",
            "[4] Magnet generator",
            "[5] Exit",
        ):
            self.assertIn(label, text)

    def test_invalid_menu_input_is_handled(self):
        output = _run_app(["9", "5"])
        self.assertIn("Invalid option!", output)
        self.assertIn("Exiting...", output)
        self.assertNotIn("[+] Generating...", output)

    def test_eof_exits_gracefully(self):
        output = _run_app([])
        self.assertIn("Exiting...", output)

    def test_keyboard_interrupt_exits_gracefully(self):
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=KeyboardInterrupt), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True), \
                mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "0"}), \
                redirect_stdout(output):
            charforge.main()  # must not raise
        self.assertIn("Exiting...", output.getvalue())

    def test_full_session_all_options(self):
        output = _run_app(["1", "y", "2", "y", "3", "CHAR", "y", "4", "y", "5"])
        self.assertEqual(output.count("[+] Generating..."), 4)
        self.assertIn("Copied to clipboard!", output)
        self.assertIn("structurally valid Tor v3", output)
        self.assertIn("does not download or retrieve content", output)

        onion_match = re.search(r"^([a-z2-7]{56}\.onion)$", output, re.MULTILINE)
        self.assertIsNotNone(onion_match)
        assert_valid_v3_address(self, onion_match.group(1))

        magnet_match = re.search(
            r"^(magnet:\?xt=urn:btih:[0-9a-f]{40})$", output, re.MULTILINE
        )
        self.assertIsNotNone(magnet_match)
        self.assertEqual(len(magnet_match.group(1).split("btih:", 1)[1]), 40)

        self.assertIsNotNone(re.search(r"^CHAR[A-Za-z0-9]{52}$", output, re.MULTILINE))

    def test_onion_uses_https_osc8_link(self):
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=_read_sequence(["2", "n"])), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True), \
                mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "1"}), \
                redirect_stdout(output):
            charforge.main()
        text = output.getvalue()
        match = re.search(
            r"\x1b]8;;https://([a-z2-7]{56}\.onion)\x1b\\([a-z2-7]{56}\.onion)\x1b]8;;\x1b\\",
            text,
        )
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), match.group(2))
        assert_valid_v3_address(self, match.group(1))

    def test_magnet_uses_osc8_link(self):
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=_read_sequence(["4", "n"])), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True), \
                mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "1"}), \
                redirect_stdout(output):
            charforge.main()
        text = output.getvalue()
        match = re.search(
            r"\x1b]8;;(magnet:\?xt=urn:btih:[0-9a-f]{40})\x1b\\([^\x1b]+)\x1b]8;;\x1b\\",
            text,
        )
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), match.group(2))

    def test_custom_prefix_too_long_is_rejected(self):
        output = _run_app(["3", "A" * 57, "5"])
        self.assertIn("Prefix must be 56 characters or fewer", output)
        self.assertNotIn("[+] Generating...", output.split("Prefix must be")[-1])
        self.assertIn("Exiting...", output)

    def test_missing_banner_warns_and_continues(self):
        missing_banner = os.path.join(tempfile.gettempdir(), "charforge-missing-banner.txt")
        output = io.StringIO()
        with mock.patch.object(charforge, "BANNER_PATH", missing_banner), \
                mock.patch.object(charforge, "copy_to_clipboard", return_value=True), \
                mock.patch("builtins.input", side_effect=_read_sequence(["1", "n"])), \
                mock.patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "0"}), \
                redirect_stdout(output):
            charforge.main()
        text = output.getvalue()
        self.assertIn("banner.txt was not found", text)
        self.assertIsNotNone(re.search(r"^[A-Za-z0-9]{56}$", text, re.MULTILINE))

    def test_clipboard_failure_warns_and_continues(self):
        output = _run_app(["1", "n"], clipboard=False)
        self.assertIn("Clipboard unavailable. Please copy the generated output manually.", output)
        self.assertNotIn("Copied to clipboard!", output)
        self.assertIn("Exiting...", output)


if __name__ == "__main__":
    unittest.main()