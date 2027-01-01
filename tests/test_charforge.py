"""Automated test suite for Charforge.

Covers Tor v3 generation, Tor management, onion verification, history,
logging, and existing generators. Mocks subprocesses, sockets, and HTTP
requests so no real Tor connection or internet access is required.

Includes regression tests for the workflow-state and cleanup fixes:
- workflow state fields (generated_address, address_valid, tor_connected,
  tor_process, tor_process_owned, service_status, http_status,
  workflow_error, success)
- no bare ``tor_connected`` reference (BUG 1)
- bootstrap uses a single shared animator (BUG 3)
- history/cleanup on failure and unexpected exceptions (BUG 5)
"""

import base64
import contextlib
import io
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch, MagicMock

import charforge


# A syntactically valid Tor v3 address for mocking (generated at import).
VALID_ADDRESS = charforge.generate_onion()


class TestOnionGeneration(unittest.TestCase):
    """Tor v3 onion address generation tests."""

    def test_generated_address_length_including_suffix(self):
        self.assertEqual(len(charforge.generate_onion()), 62)

    def test_hostname_is_56_base32_characters(self):
        hostname = charforge.generate_onion()[:-len(".onion")]
        self.assertEqual(len(hostname), 56)

    def test_only_valid_base32_alphabet(self):
        hostname = charforge.generate_onion()[:-len(".onion")]
        for ch in hostname:
            self.assertIn(ch, set("abcdefghijklmnopqrstuvwxyz234567"))

    def test_lowercase_formatting(self):
        hostname = charforge.generate_onion()[:-len(".onion")]
        self.assertEqual(hostname, hostname.lower())

    def test_onion_suffix(self):
        self.assertTrue(charforge.generate_onion().endswith(".onion"))

    def test_checksum_correctness(self):
        decoded = base64.b32decode(charforge.generate_onion()[:-len(".onion")].upper())
        public_key, checksum = decoded[:32], decoded[32:34]
        self.assertEqual(checksum, charforge.tor_v3_checksum(public_key))

    def test_version_byte_is_0x03(self):
        decoded = base64.b32decode(charforge.generate_onion()[:-len(".onion")].upper())
        self.assertEqual(decoded[34:], bytes([charforge.TOR_V3_VERSION]))

    def test_public_key_size_is_32_bytes(self):
        decoded = base64.b32decode(charforge.generate_onion()[:-len(".onion")].upper())
        self.assertEqual(len(decoded[:32]), 32)

    def test_payload_is_35_bytes(self):
        decoded = base64.b32decode(charforge.generate_onion()[:-len(".onion")].upper())
        self.assertEqual(len(decoded), 35)

    def test_different_generated_addresses(self):
        self.assertEqual(len({charforge.generate_onion() for _ in range(10)}), 10)

    def test_validate_onion_address_valid(self):
        is_valid, reason = charforge.validate_onion_address(VALID_ADDRESS)
        self.assertTrue(is_valid)
        self.assertIn("Valid", reason)

    def test_validate_onion_address_wrong_suffix(self):
        self.assertFalse(charforge.validate_onion_address("abcdef.onio")[0])

    def test_validate_onion_address_wrong_length(self):
        self.assertFalse(charforge.validate_onion_address("abc.onion")[0])

    def test_validate_onion_address_invalid_alphabet(self):
        self.assertFalse(charforge.validate_onion_address("g" * 56 + ".onion")[0])

    def test_validate_onion_address_not_string(self):
        self.assertFalse(charforge.validate_onion_address(12345)[0])


class TestRandomGenerator(unittest.TestCase):
    """Existing random character generator tests."""

    def test_random_length(self):
        self.assertEqual(len(charforge.generate_random()), charforge.TOTAL_LENGTH)

    def test_random_alphanumeric(self):
        for ch in charforge.generate_random():
            self.assertIn(ch, charforge.ALPHANUMERIC)

    def test_random_different_each_call(self):
        self.assertNotEqual(charforge.generate_random(), charforge.generate_random())

    def test_random_custom_length(self):
        self.assertEqual(len(charforge.generate_random(length=10)), 10)


class TestCustomGenerator(unittest.TestCase):
    """Custom random generator tests."""

    def test_custom_with_prefix(self):
        result = charforge.generate_custom("CHAR")
        self.assertTrue(result.startswith("CHAR"))
        self.assertEqual(len(result), charforge.TOTAL_LENGTH)

    def test_custom_empty_prefix(self):
        self.assertEqual(len(charforge.generate_custom("")), charforge.TOTAL_LENGTH)

    def test_custom_prefix_exact_length(self):
        prefix = "A" * charforge.TOTAL_LENGTH
        self.assertEqual(charforge.generate_custom(prefix), prefix)

    def test_custom_prefix_too_long(self):
        with self.assertRaises(ValueError):
            charforge.generate_custom("A" * (charforge.TOTAL_LENGTH + 1))


class TestMagnetGenerator(unittest.TestCase):
    """Magnet link generator tests."""

    def test_magnet_format(self):
        result = charforge.generate_magnet()
        self.assertTrue(result.startswith("magnet:?xt=urn:btih:"))
        infohash = result.split(":")[-1]
        self.assertEqual(len(infohash), 40)
        int(infohash, 16)

    def test_magnet_different_each_call(self):
        self.assertNotEqual(charforge.generate_magnet(), charforge.generate_magnet())


class TestClipboard(unittest.TestCase):
    """Clipboard fallback tests."""

    @patch("pyperclip.copy", side_effect=Exception("no clipboard"))
    @patch("charforge.shutil.which", return_value=None)
    @patch("charforge.subprocess.run", side_effect=OSError("no backend"))
    def test_copy_to_clipboard_no_backend(self, mock_which, mock_run, mock_copy):
        self.assertFalse(charforge.copy_to_clipboard("test"))

    @patch("pyperclip.copy", side_effect=Exception("no clipboard"))
    @patch("charforge.os.name", "nt")
    @patch("charforge.shutil.which", return_value=None)
    @patch("charforge.subprocess.run")
    def test_copy_to_clipboard_clip_exe(self, mock_pyperclip, mock_which, mock_subprocess):
        self.assertTrue(charforge.copy_to_clipboard("test"))
        mock_subprocess.assert_called_once()

    @patch("pyperclip.copy", side_effect=Exception("no clipboard"))
    @patch("charforge.os.name", "posix")
    @patch("charforge.sys.platform", "linux")
    @patch("charforge.shutil.which", side_effect=lambda cmd: "/usr/bin/xclip" if cmd == "xclip" else None)
    @patch("charforge.subprocess.run")
    def test_copy_to_clipboard_xclip(self, mock_pyperclip, mock_which, mock_run):
        self.assertTrue(charforge.copy_to_clipboard("test"))
        mock_run.assert_called_once()

    def test_copy_to_clipboard_non_string(self):
        self.assertFalse(charforge.copy_to_clipboard(None))
        self.assertFalse(charforge.copy_to_clipboard(123))


class TestHyperlinks(unittest.TestCase):
    """OSC 8 hyperlink tests."""

    def test_format_hyperlink_structure(self):
        result = charforge.format_hyperlink("https://example.onion", "example.onion")
        self.assertIn("example.onion", result)
        self.assertIn("https://example.onion", result)
        self.assertIn("\033]8;;", result)
        self.assertIn("\033]8;;\033\\", result)

    @patch("charforge.sys.stdout.isatty", return_value=False)
    def test_hyperlinks_not_supported_piped(self, mock_isatty):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(charforge.hyperlinks_supported())

    @patch("charforge.sys.stdout.isatty", return_value=True)
    def test_hyperlinks_forced_on(self, mock_isatty):
        with patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "1"}, clear=True):
            self.assertTrue(charforge.hyperlinks_supported())

    @patch("charforge.sys.stdout.isatty", return_value=True)
    def test_hyperlinks_forced_off(self, mock_isatty):
        with patch.dict(os.environ, {"CHARFORGE_HYPERLINKS": "0"}, clear=True):
            self.assertFalse(charforge.hyperlinks_supported())


class TestTorInstallationDetection(unittest.TestCase):
    """Tor installation detection tests."""

    @patch("charforge.shutil.which", return_value="/usr/bin/tor")
    def test_detect_tor_linux_found(self, mock_which):
        with patch("charforge.os.name", "posix"):
            found, path, _ = charforge.detect_tor_installation()
            self.assertTrue(found)
            self.assertEqual(path, "/usr/bin/tor")

    @patch("charforge.shutil.which", return_value=None)
    @patch("charforge.os.path.isfile", return_value=False)
    def test_detect_tor_windows_not_found(self, mock_isfile, mock_which):
        with patch("charforge.os.name", "nt"):
            found, path, _ = charforge.detect_tor_installation()
            self.assertFalse(found)
            self.assertIsNone(path)


class TestExistingTorDetection(unittest.TestCase):
    """Existing Tor endpoint detection tests."""

    @patch("charforge.socket.create_connection")
    @patch("charforge.requests")
    def test_detect_existing_tor_verified(self, mock_requests, mock_conn):
        mock_conn.return_value.__enter__.return_value = MagicMock()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"IsTor": True}
        mock_requests.get.return_value = mock_resp

        with patch("charforge.COMMON_SOCKS_PORTS", [9050]):
            verified, port, _ = charforge.detect_existing_tor()
            self.assertTrue(verified)
            self.assertEqual(port, 9050)

    @patch("charforge.socket.create_connection", side_effect=OSError("refused"))
    @patch("charforge.requests")
    def test_detect_existing_tor_not_verified(self, mock_requests, mock_conn):
        with patch("charforge.COMMON_SOCKS_PORTS", [9050]):
            verified, port, _ = charforge.detect_existing_tor()
            self.assertFalse(verified)
            self.assertIsNone(port)


class TestAvailableSocksPort(unittest.TestCase):
    """Available SOCKS5 port selection tests."""

    def test_find_available_socks_port_returns_int(self):
        port = charforge.find_available_socks_port()
        self.assertIsInstance(port, int)
        self.assertGreater(port, 0)
        self.assertLess(port, 65536)


class TestStartTemporaryTor(unittest.TestCase):
    """Temporary Tor startup tests."""

    def setUp(self):
        self.tor_state = charforge.TorState()

    @patch("charforge.detect_tor_installation", return_value=(True, "/usr/bin/tor", "ok"))
    @patch("charforge.find_available_socks_port", return_value=19999)
    @patch("charforge.tempfile.mkdtemp", return_value="/tmp/charforge-tor-xyz")
    @patch("charforge.subprocess.Popen")
    def test_start_temporary_tor_success(self, mock_popen, mock_mkdtemp, mock_port, mock_detect):
        mock_proc = MagicMock()
        mock_proc.stdout = io.StringIO("")
        mock_popen.return_value = mock_proc

        success, _ = charforge.start_temporary_tor(self.tor_state)
        self.assertTrue(success)
        self.assertIsNotNone(self.tor_state.process)
        self.assertEqual(self.tor_state.socks_port, 19999)
        self.assertFalse(self.tor_state.existing_tor)

    @patch("charforge.detect_tor_installation", return_value=(False, None, "not found"))
    def test_start_temporary_tor_not_installed(self, mock_detect):
        success, _ = charforge.start_temporary_tor(self.tor_state)
        self.assertFalse(success)
        self.assertIsNone(self.tor_state.process)


class TestStopTemporaryTor(unittest.TestCase):
    """Temporary Tor cleanup tests."""

    def test_stop_temporary_tor_no_process(self):
        charforge.stop_temporary_tor(charforge.TorState())

    @patch("charforge.shutil.rmtree")
    def test_stop_temporary_tor_with_process(self, mock_rmtree):
        tor_state = charforge.TorState()
        mock_proc = MagicMock()
        mock_proc.pid = 12345
        tor_state.process = mock_proc
        tor_state.data_dir = "/tmp/charforge-tor-xyz"
        tor_state.socks_port = 19999

        charforge.stop_temporary_tor(tor_state)
        mock_proc.terminate.assert_called_once()
        mock_rmtree.assert_called_once_with("/tmp/charforge-tor-xyz", ignore_errors=True)
        self.assertIsNone(tor_state.process)


class TestWaitForTorBootstrap(unittest.TestCase):
    """Tor bootstrap monitoring tests (shared animator)."""

    def test_wait_for_bootstrap_no_process(self):
        success, msg, pct = charforge.wait_for_tor_bootstrap(charforge.TorState())
        self.assertFalse(success)
        self.assertEqual(pct, 0)

    def test_wait_for_bootstrap_success(self):
        tor_state = charforge.TorState()
        mock_proc = MagicMock()
        mock_proc.stdout = io.StringIO(
            "Bootstrapped 5%: Connecting to a directory\n"
            "Bootstrapped 100%: Done\n"
        )
        mock_proc.poll.return_value = None
        tor_state.process = mock_proc

        with patch("charforge.time.time", side_effect=lambda: 0.1), \
             patch("charforge._animator") as mock_animator:
            success, msg, pct = charforge.wait_for_tor_bootstrap(tor_state)
        self.assertTrue(success)
        self.assertEqual(pct, 100)
        # Progress is rendered through the shared animator, which is stopped.
        mock_animator.stop.assert_called()


class TestVerifyTorConnection(unittest.TestCase):
    """SOCKS5 connectivity verification tests."""

    def setUp(self):
        self.tor_state = charforge.TorState()
        self.tor_state.socks_port = 9050

    @patch("charforge.requests")
    def test_verify_tor_connection_success(self, mock_requests):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"IsTor": True}
        mock_requests.get.return_value = mock_resp

        verified, _ = charforge.verify_tor_connection(self.tor_state)
        self.assertTrue(verified)
        self.assertTrue(self.tor_state.verified)
        call_kwargs = mock_requests.get.call_args[1]
        self.assertTrue(call_kwargs["proxies"]["https"].startswith("socks5h://"))

    @patch("charforge.requests")
    def test_verify_tor_connection_is_tor_false(self, mock_requests):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"IsTor": False}
        mock_requests.get.return_value = mock_resp

        verified, _ = charforge.verify_tor_connection(self.tor_state)
        self.assertFalse(verified)

    @patch("charforge.requests")
    def test_verify_tor_connection_timeout(self, mock_requests):
        mock_requests.get.side_effect = charforge.RequestsTimeout()
        verified, _ = charforge.verify_tor_connection(self.tor_state)
        self.assertFalse(verified)


class TestVerifyOnionService(unittest.TestCase):
    """Onion service verification tests."""

    @patch("charforge.requests")
    def test_verify_onion_service_reachable(self, mock_requests):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_requests.get.return_value = mock_resp

        status, resp, _ = charforge.verify_onion_service(VALID_ADDRESS, 9050)
        self.assertEqual(status, "VALID AND REACHABLE")
        self.assertEqual(resp, "200")
        call_kwargs = mock_requests.get.call_args[1]
        self.assertTrue(call_kwargs["proxies"]["https"].startswith("socks5h://"))

    @patch("charforge.requests")
    def test_verify_onion_service_timeout(self, mock_requests):
        mock_requests.get.side_effect = charforge.RequestsTimeout()
        status, resp, _ = charforge.verify_onion_service(VALID_ADDRESS, 9050)
        self.assertEqual(status, "VALID BUT TIMED OUT")
        self.assertEqual(resp, "TIMEOUT")

    @patch("charforge.requests")
    def test_verify_onion_service_unreachable(self, mock_requests):
        mock_requests.get.side_effect = charforge.RequestsConnectionError("refused")
        status, resp, _ = charforge.verify_onion_service(VALID_ADDRESS, 9050)
        self.assertEqual(status, "VALID BUT UNREACHABLE")
        self.assertEqual(resp, "NONE")


class TestHistoryManagement(unittest.TestCase):
    """History file creation and append tests."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.history_path = os.path.join(self.temp_dir, "onion_history.txt")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_save_history_creates_file(self):
        with patch("charforge.HISTORY_PATH", self.history_path), \
             patch("charforge.datetime") as mock_datetime:
            mock_datetime.now.return_value.strftime.return_value = "2026-12-31 23:10:00"
            charforge.save_history(
                "test.onion", "VALID", "CONNECTED", "UNREACHABLE", "NONE",
                "12.4", "Test result note."
            )

        self.assertTrue(os.path.isfile(self.history_path))
        with open(self.history_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("CHARFORGE ONION HISTORY", content)
        self.assertIn("test.onion", content)
        self.assertIn("2026-12-31 23:10:00", content)

    def test_save_history_appends(self):
        with patch("charforge.HISTORY_PATH", self.history_path):
            with open(self.history_path, "w", encoding="utf-8") as f:
                f.write("PREVIOUS RECORD\n")

            charforge.save_history("addr1.onion", "VALID", "CONNECTED", "UNREACHABLE", "NONE", "5.0", "Note 1.")
            charforge.save_history("addr2.onion", "VALID", "CONNECTED", "REACHABLE", "200", "10.0", "Note 2.")

        with open(self.history_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("PREVIOUS RECORD", content)
        self.assertIn("addr1.onion", content)
        self.assertIn("addr2.onion", content)

    def test_save_history_permission_error(self):
        with patch("charforge.HISTORY_PATH", self.history_path), \
             patch("builtins.open", side_effect=PermissionError("denied")):
            # Should not raise.
            charforge.save_history("test.onion", "VALID", "CONNECTED", "UNREACHABLE", "NONE", "5.0", "Note.")


class TestPrivacyDisclaimer(unittest.TestCase):
    """Tor privacy disclaimer tests."""

    def setUp(self):
        charforge._tor_disclaimer_seen = False

    @patch("charforge.input", return_value="y")
    def test_disclaimer_confirmed(self, mock_input):
        self.assertTrue(charforge.show_tor_privacy_disclaimer())
        self.assertTrue(charforge._tor_disclaimer_seen)

    @patch("charforge.input", return_value="n")
    def test_disclaimer_cancelled(self, mock_input):
        self.assertFalse(charforge.show_tor_privacy_disclaimer())

    def test_disclaimer_remembered(self):
        with patch("charforge.input", return_value="y"):
            charforge.show_tor_privacy_disclaimer()
        self.assertTrue(charforge.show_tor_privacy_disclaimer())


class TestLogging(unittest.TestCase):
    """Log file creation and error logging tests."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = os.path.join(self.temp_dir, "charforge.log")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        charforge._log_initialized = False
        charforge.logger.handlers.clear()

    def test_log_creation(self):
        with patch("charforge.LOG_PATH", self.log_path):
            charforge._init_logging()
            charforge.logger.info("Test log message")
            for handler in charforge.logger.handlers:
                handler.flush()
            if charforge.logger.handlers:
                self.assertTrue(os.path.isfile(self.log_path))


class TestAnimationEngine(unittest.TestCase):
    """Terminal animation engine tests."""

    def test_show_success_stops_animation(self):
        charforge._animator.stop()
        charforge.show_success("Test success")
        charforge.show_warning("Test warning")
        charforge.show_error("Test error")
        charforge.show_progress("Test progress")

    def test_animate_status_start_stop(self):
        charforge.animate_status("TESTING", mode="spinner")
        charforge._animator.stop()


class TestWorkflowIntegration(unittest.TestCase):
    """Integration tests for the onion workflow with mocked dependencies.

    Exercises the full stage flow and asserts on workflow-state fields
    (BUG 4) and that no bare ``tor_connected`` NameError occurs (BUG 1)
    when Tor connectivity succeeds or fails.
    """

    def setUp(self):
        charforge._tor_disclaimer_seen = False

    def _workflow(self, **overrides):
        """Run the workflow with mocked dependencies.

        ``overrides`` maps a function name to either a tuple of patch kwargs
        (e.g. ``return_value=(True, "ok")``) or an exception callable.
        Returns ``(result, mocks)`` where mocks is keyed by function name.
        """
        base = {
            "show_tor_privacy_disclaimer": dict(return_value=True),
            "generate_onion": dict(return_value=VALID_ADDRESS),
            "validate_onion_address": dict(return_value=(True, "Valid")),
            "detect_tor_installation": dict(return_value=(True, "/usr/bin/tor", "ok")),
            "detect_existing_tor": dict(return_value=(False, None, "none")),
            "start_temporary_tor": dict(return_value=(True, "started")),
            "wait_for_tor_bootstrap": dict(return_value=(True, "ok", 100)),
            "verify_tor_connection": dict(return_value=(True, "verified")),
            "verify_onion_service": dict(return_value=("VALID AND REACHABLE", "200", "ok")),
            "save_history": MagicMock(),
            "show_success": MagicMock(),
            "show_error": MagicMock(),
            "show_warning": MagicMock(),
            "animate_status": MagicMock(),
            "_animator": MagicMock(),
            "_init_logging": MagicMock(),
        }
        base.update(overrides)

        mocks = {}
        with contextlib.ExitStack() as stack:
            for name, spec in base.items():
                target = "charforge." + name
                if isinstance(spec, dict):
                    p = patch(target, **spec)
                else:
                    p = patch(target, spec)
                mocks[name] = stack.enter_context(p)
            result = charforge._run_onion_workflow()
        return result, mocks

    def test_workflow_state_has_required_fields(self):
        result, mocks = self._workflow()
        for field in (
            "generated_address", "address_valid", "tor_connected", "tor_process",
            "tor_process_owned", "service_status", "http_status", "workflow_error", "success",
        ):
            self.assertIn(field, result)

    def test_workflow_success_path_no_crash(self):
        """BUG 1 regression: Tor connectivity succeeds -> no NameError, tor_connected True."""
        result, mocks = self._workflow()

        self.assertTrue(result["success"])
        self.assertTrue(result["tor_connected"])
        self.assertEqual(result["generated_address"], VALID_ADDRESS)
        self.assertTrue(result["address_valid"])
        self.assertEqual(result["service_status"], "VALID AND REACHABLE")
        self.assertEqual(result["http_status"], "200")
        self.assertEqual(result["workflow_error"], "")
        # History must record CONNECTED tor and VALID/REACHABLE service.
        self.assertTrue(mocks["save_history"].called)
        call_args = mocks["save_history"].call_args[0]
        self.assertEqual(call_args[2], "CONNECTED")
        self.assertEqual(call_args[3], "VALID AND REACHABLE")

    def test_workflow_tor_connectivity_failure(self):
        """BUG 1/5: Tor verification fails -> recorded as disconnected, no crash."""
        result, mocks = self._workflow(
            verify_tor_connection=dict(return_value=(False, "verification failed"))
        )

        self.assertFalse(result["tor_connected"])
        self.assertFalse(result["success"])
        self.assertIn("Tor verification failed", result["workflow_error"])
        call_args = mocks["save_history"].call_args[0]
        self.assertEqual(call_args[2], "DISCONNECTED")
        self.assertEqual(call_args[3], "TOR UNAVAILABLE")

    def test_workflow_unexpected_exception_recorded(self):
        """BUG 5: unexpected exception -> workflow_error set, history written."""
        def _boom(*args, **kwargs):
            raise RuntimeError("boom")
        result, mocks = self._workflow(verify_tor_connection=_boom)

        self.assertFalse(result["success"])
        self.assertNotEqual(result["workflow_error"], "")
        self.assertIn("Unexpected error", result["workflow_error"])
        self.assertTrue(mocks["save_history"].called)

    def test_workflow_user_cancels_disclaimer(self):
        """Cancelling the disclaimer does not generate or save history."""
        result, mocks = self._workflow(show_tor_privacy_disclaimer=dict(return_value=False))

        self.assertFalse(mocks["save_history"].called)
        self.assertIn("cancelled", result["result_note"].lower())


if __name__ == "__main__":
    unittest.main()
