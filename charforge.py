"""Charforge - lightweight random string, Tor v3 onion, custom and magnet generator."""

import base64
import hashlib
import logging
import logging.handlers
import os
import secrets
import shutil
import socket
import string
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Optional dependencies
try:
    import requests
    from requests.exceptions import Timeout as RequestsTimeout
    from requests.exceptions import ConnectionError as RequestsConnectionError
    REQUESTS_AVAILABLE = True
except ImportError:  # pragma: no cover - handled at runtime
    requests = None
    RequestsTimeout = Exception
    RequestsConnectionError = Exception
    REQUESTS_AVAILABLE = False

try:
    import pyperclip
    PYPERCLIP_AVAILABLE = True
except ImportError:  # pragma: no cover - handled at runtime
    pyperclip = None
    PYPERCLIP_AVAILABLE = False

# ── Violet terminal theme (Onion Browser-inspired palette) ─────────────
DEEP_VIOLET = "\033[38;5;93m"
PURPLE = "\033[38;5;99m"
LAVENDER = "\033[38;5;183m"
LIGHT_VIOLET = "\033[38;5;177m"
WHITE = "\033[97m"
GREY = "\033[90m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"

# ── Constants ──────────────────────────────────────────────────────────
TOTAL_LENGTH = 56
ALPHANUMERIC = string.ascii_letters + string.digits
TOR_V3_VERSION = 0x03
ONION_CHECKSUM_PREFIX = b".onion checksum"

TOR_CHECK_ENDPOINT = "https://check.torproject.org/api/ip"
TOR_BOOTSTRAP_TIMEOUT = 120  # seconds
COMMON_SOCKS_PORTS = [9050, 9150]

BASE_DIR = Path(__file__).resolve().parent
BANNER_PATH = BASE_DIR / "banner.txt"
HISTORY_PATH = BASE_DIR / "onion_history.txt"
LOG_PATH = BASE_DIR / "charforge.log"

ONION_DISCLAIMER = (
    "Charforge generates a fresh, random, structurally valid Tor v3 onion address using "
    "an Ed25519 key pair. The address is not verified, and there is no guarantee that "
    "a service exists at it or that it is reachable. When you choose onion generation, "
    "Charforge may temporarily connect to Tor (existing or a temporary local process) "
    "to verify the address and route the verification request through Tor. It does not "
    "deploy or host an onion service. Use Tor Browser and exercise caution when visiting "
    "unknown onion addresses."
)

MAGNET_DISCLAIMER = (
    "Charforge generates synthetic BitTorrent magnet URIs using randomly generated "
    "infohashes. These identifiers are not associated with verified torrent content and "
    "may not resolve to any actual torrent. Charforge does not download or retrieve content."
)

TOR_PRIVACY_DISCLAIMER = (
    "Charforge will temporarily use the Tor network for onion verification. "
    "Connections routed through Tor may be visible to Tor infrastructure. "
    "Charforge will not intentionally route unrelated system traffic through "
    "this temporary connection. Existing Tor sessions will not be terminated."
)

# ── Logging ────────────────────────────────────────────────────────────
logger = logging.getLogger("charforge")
logger.setLevel(logging.DEBUG)
_log_initialized = False


def _init_logging():
    """Initialize rotating file logging. Never raises; logging failure is safe to ignore."""
    global _log_initialized
    if _log_initialized:
        return
    _log_initialized = True
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    try:
        handler = logging.handlers.RotatingFileHandler(
            LOG_PATH, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    except Exception:  # pragma: no cover - filesystem errors are environmental
        pass


# ── Tor state ──────────────────────────────────────────────────────────
class TorState:
    """Tracks ownership of a Tor process started by Charforge for safe cleanup."""

    def __init__(self):
        self.process = None  # subprocess.Popen for temporary Tor
        self.data_dir = None  # Path to temp data directory
        self.socks_port = None  # int
        self.existing_tor = False  # True if reusing an existing verified endpoint
        self.verified = False  # True if SOCKS5 verified via check.torproject.org

    def cleanup(self):
        """Stop the temporary Tor process (only if we own it) and remove its data dir."""
        if self.process is not None:
            try:
                self.process.terminate()
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=10)
            except Exception:
                logger.exception("Error terminating temporary Tor process")
            finally:
                self.process = None
        if self.data_dir is not None:
            try:
                shutil.rmtree(self.data_dir, ignore_errors=True)
            except Exception:
                logger.exception("Error removing temporary Tor data directory")
            finally:
                self.data_dir = None


# ── Helpers ────────────────────────────────────────────────────────────

def _print_plain(value):
    try:
        print(value)
    except UnicodeEncodeError:
        print(value.encode("ascii", "replace").decode("ascii"))


def _can_encode(text):
    """Return True if the current stdout encoding can represent text."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def _print_safe(value=""):
    """Print safely, falling back to an ASCII rendering when the console
    encoding cannot represent characters (e.g. box-drawing on cp1252)."""
    try:
        print(value)
    except UnicodeEncodeError:
        print(value.encode("ascii", "replace").decode("ascii"))


def _print_hyperlink_line(hyperlink, plain_value):
    try:
        print(hyperlink)
    except UnicodeEncodeError:
        _print_plain(plain_value)


def _supports_ansi():
    """Best-effort detection of ANSI escape support."""
    if os.name == "nt":
        return bool(os.environ.get("WT_SESSION")) or os.environ.get("ConEmuANSI") == "ON"
    term = os.environ.get("TERM", "").lower()
    return term not in ("dumb", "") and ("tmux" not in term and "screen" not in term)


def _colour(text, colour):
    if _supports_ansi():
        return f"{colour}{text}{RESET}"
    return text


# ── Existing generation functions (preserved) ──────────────────────────

def load_banner():
    """Return banner.txt contents, or None when the file is missing or unreadable."""
    try:
        with open(BANNER_PATH, "r", encoding="utf-8") as banner_file:
            return banner_file.read()
    except Exception:
        return None


def show_banner():
    banner = load_banner()
    if banner is None:
        print(_colour(
            f"[!] banner.txt was not found or could not be read. Continuing without the banner.",
            YELLOW,
        ))
        return
    _print_plain(_colour(banner, DEEP_VIOLET))


def generate_random(length=TOTAL_LENGTH, alphabet=ALPHANUMERIC):
    """Generate a cryptographically secure random string."""
    return "".join(secrets.choice(alphabet) for _ in range(length))


def tor_v3_checksum(public_key):
    """Calculate the two-byte Tor v3 checksum for an Ed25519 public key."""
    payload = ONION_CHECKSUM_PREFIX + public_key + bytes([TOR_V3_VERSION])
    return hashlib.sha3_256(payload).digest()[:2]


def generate_onion():
    """Generate a syntactically valid Tor v3 onion address.

    A fresh Ed25519 key pair is generated. The raw 32-byte public key is
    combined with its SHA-3-256 based checksum and the v3 version byte, and
    the resulting 35 bytes are Base32-encoded. The address is structurally
    valid, but no service is guaranteed to exist at it.
    """
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    del private_key  # Only the public key is needed; never persist the private key.

    # 32-byte key + 2-byte checksum + 1-byte version = 35 bytes = 56 Base32 chars.
    hostname = base64.b32encode(
        public_key + tor_v3_checksum(public_key) + bytes([TOR_V3_VERSION])
    ).decode("ascii").lower().rstrip("=")
    return f"{hostname}.onion"


def validate_onion_address(address):
    """Validate a Tor v3 onion address structure and checksum.

    Returns (is_valid, reason) where is_valid is a bool and reason is a
    human-readable string describing the result.
    """
    if not isinstance(address, str):
        return False, "Address is not a string."
    if not address.endswith(".onion"):
        return False, "Address does not end with .onion."
    hostname = address[:-len(".onion")]
    if len(hostname) != 56:
        return False, f"Hostname is {len(hostname)} characters, expected 56."
    allowed = set("abcdefghijklmnopqrstuvwxyz234567")
    if any(ch not in allowed for ch in hostname):
        return False, "Hostname contains characters outside the Base32 alphabet a-z2-7."
    try:
        decoded = base64.b32decode(hostname.upper())
    except Exception:
        return False, "Hostname is not valid Base32."
    if len(decoded) != 35:
        return False, f"Decoded payload is {len(decoded)} bytes, expected 35."
    public_key = decoded[:32]
    checksum = decoded[32:34]
    version_byte = decoded[34:]
    if version_byte != bytes([TOR_V3_VERSION]):
        return False, f"Version byte is {version_byte.hex()}, expected 03."
    expected_checksum = tor_v3_checksum(public_key)
    if checksum != expected_checksum:
        return False, "Checksum does not match SHA3-256('.onion checksum' + public_key + 0x03)."
    return True, "Valid Tor v3 address structure and checksum."


def generate_custom(prefix):
    """Generate a 56-character value that starts with the supplied prefix."""
    if len(prefix) > TOTAL_LENGTH:
        raise ValueError(
            f"Prefix must be {TOTAL_LENGTH} characters or fewer (got {len(prefix)})."
        )
    remaining = TOTAL_LENGTH - len(prefix)
    if remaining == 0:
        return prefix
    return prefix + generate_random(remaining)


def generate_magnet():
    """Generate a synthetic BitTorrent v1 magnet URI with a fresh random infohash."""
    infohash = secrets.token_hex(20)
    return f"magnet:?xt=urn:btih:{infohash}"


# ── Clipboard (preserved) ──────────────────────────────────────────────

def copy_to_clipboard(text):
    """Copy text to the clipboard, returning True only on confirmed success."""
    if not isinstance(text, str):
        return False

    try:
        import pyperclip as _pyperclip

        _pyperclip.copy(text)
        return True
    except Exception:
        pass

    commands = []
    if os.name == "nt":
        commands = [["clip"]]
    elif sys.platform == "darwin":
        commands = [["pbcopy"]]
    else:
        if shutil.which("wl-copy"):
            commands.append(["wl-copy"])
        if shutil.which("xclip"):
            commands.append(["xclip", "-selection", "clipboard"])

    for command in commands:
        try:
            subprocess.run(
                command,
                input=text,
                text=True,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except (OSError, subprocess.SubprocessError, UnicodeError):
            continue
    return False


# ── Hyperlinks (preserved) ─────────────────────────────────────────────

def format_hyperlink(url, display_text):
    """Wrap display_text in an OSC 8 hyperlink pointing at url."""
    return f"\033]8;;{url}\033\\{display_text}\033]8;;\033\\"


def hyperlinks_supported():
    """Best-effort detection of terminal hyperlink support."""
    override = os.environ.get("CHARFORGE_HYPERLINKS", "").strip().lower()
    if override in {"0", "false", "no", "off"}:
        return False
    if override in {"1", "true", "yes", "on"}:
        return True

    if not sys.stdout.isatty():
        return False

    program = os.environ.get("TERM_PROGRAM", "")
    if program == "Apple_Terminal":
        return False
    supported_programs = {
        "iTerm.app", "WezTerm", "vscode", "Hyper", "kitty", "Ghostty",
        "Windows Terminal",
    }
    if program in supported_programs:
        return True
    if os.name == "nt":
        return bool(os.environ.get("WT_SESSION"))

    term = os.environ.get("TERM", "").lower()
    if term in {"dumb"} or "tmux" in term or "screen" in term:
        return False
    return term.startswith(("xterm-", "alacritty", "foot"))


def _check_mark():
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "✓".encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return "+"
    return "✓"


# ── Tor detection and management ───────────────────────────────────────

def detect_tor_installation():
    """Detect whether the Tor executable is installed on this system.

    Returns (found: bool, path: str or None, message: str).
    """
    tor_path = shutil.which("tor")
    if tor_path:
        logger.info("Tor installation detected at %s", tor_path)
        return True, tor_path, "Tor executable found."

    if os.name == "nt":
        # Common Windows Tor Browser locations
        candidates = [
            r"C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe",
            r"C:\Program Files (x86)\Tor Browser\Browser\TorBrowser\Tor\tor.exe",
            os.path.expanduser(r"~\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                logger.info("Tor installation detected at %s", candidate)
                return True, candidate, "Tor executable found."
        msg = "Tor executable not found. Install Tor or Tor Browser."
        logger.warning(msg)
        return False, None, msg

    if sys.platform == "darwin":
        candidates = [
            "/Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
            os.path.expanduser("~/Applications/Tor Browser.app/Contents/MacOS/Tor/tor"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                logger.info("Tor installation detected at %s", candidate)
                return True, candidate, "Tor executable found."
        msg = "Tor executable not found. Install Tor Browser."
        logger.warning(msg)
        return False, None, msg

    # Linux: check systemd availability before referencing it
    systemd_available = shutil.which("systemctl") is not None
    msg = (
        "Tor executable not found. Install Tor (e.g. sudo apt install tor). "
        f"systemd available: {systemd_available}."
    )
    logger.warning(msg)
    return False, None, msg


def _socks_port_open(port, timeout=1.0):
    """Check whether a SOCKS5 port is open on 127.0.0.1."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def detect_existing_tor():
    """Check common local SOCKS5 ports for an existing verified Tor endpoint.

    An open port alone is not proof of Tor; the endpoint must route through
    Tor (verified via https://check.torproject.org/api/ip).

    Returns (verified: bool, port: int or None, message: str).
    """
    for port in COMMON_SOCKS_PORTS:
        if not _socks_port_open(port, timeout=1.0):
            continue
        if REQUESTS_AVAILABLE and requests is not None:
            try:
                proxies = {"https": f"socks5h://127.0.0.1:{port}"}
                resp = requests.get(
                    TOR_CHECK_ENDPOINT, proxies=proxies, timeout=(5, 5)
                )
                data = resp.json()
                if data.get("IsTor") is True:
                    logger.info("Existing verified Tor detected on port %d", port)
                    return True, port, f"Existing Tor verified on port {port}."
            except Exception:
                # Port open but not Tor, or check failed; try next port
                continue
        else:
            # No requests library; an open port is not sufficient proof
            continue
    msg = "No existing verified Tor endpoint found on common SOCKS5 ports."
    logger.info(msg)
    return False, None, msg


def find_available_socks_port():
    """Find an available local SOCKS5 port bound only to 127.0.0.1.

    Returns an int port number.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
    logger.info("Available SOCKS5 port selected: %d", port)
    return port


def start_temporary_tor(tor_state):
    """Start a temporary Tor process owned by Charforge.

    Creates a temp data directory, starts Tor on a local SOCKS port, and
    stores the process reference in tor_state for cleanup.

    Returns (success: bool, message: str).
    """
    found, tor_path, msg = detect_tor_installation()
    if not found:
        logger.error(msg)
        return False, msg

    try:
        port = find_available_socks_port()
    except OSError as exc:
        msg = f"Could not find an available SOCKS5 port: {exc}"
        logger.error(msg)
        return False, msg

    try:
        data_dir = Path(tempfile.mkdtemp(prefix="charforge-tor-"))
    except OSError as exc:
        msg = f"Could not create temporary Tor data directory: {exc}"
        logger.error(msg)
        return False, msg

    cmd = [
        tor_path,
        "--SocksPort", f"127.0.0.1:{port}",
        "--DataDirectory", str(data_dir),
        "--Log", "NOTICE stdout",
    ]
    logger.info("Starting temporary Tor: %s", " ".join(cmd))
    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        msg = f"Failed to start Tor process: {exc}"
        logger.error(msg)
        try:
            shutil.rmtree(data_dir, ignore_errors=True)
        except Exception:
            pass
        return False, msg

    tor_state.process = process
    tor_state.data_dir = data_dir
    tor_state.socks_port = port
    tor_state.existing_tor = False
    logger.info("Temporary Tor started (PID %d, port %d)", process.pid, port)
    return True, f"Temporary Tor started on port {port} (PID {process.pid})."


def wait_for_tor_bootstrap(tor_state):
    """Monitor Tor bootstrap progress until 100% or timeout.

    Reads the Tor process stdout and extracts bootstrap percentages.
    Displays actual progress when available; otherwise shows an animated
    waiting indicator.

    Returns (success: bool, message: str, progress: int).
    """
    if tor_state.process is None or tor_state.process.stdout is None:
        return False, "No Tor process output to monitor.", 0

    start_time = time.time()
    last_progress = 0
    # Use the shared animator so bootstrap progress is the only thing rendered
    # and no separate animation thread overlaps with the workflow's output.
    animation = _animator

    try:
        for line in iter(tor_state.process.stdout.readline, ""):
            if not line:
                if tor_state.process.poll() is not None:
                    break
                continue
            line = line.strip()
            logger.debug("Tor bootstrap: %s", line)

            # Extract bootstrap percentage from Tor log lines like:
            # "Bootstrapped 85%: Connected to the Tor network"
            for token in line.split():
                if token.endswith("%"):
                    try:
                        pct = int(token.rstrip("%"))
                        if pct > last_progress:
                            last_progress = pct
                            animation.show_progress(f"BOOTSTRAPPING TOR [{pct}%]")
                    except ValueError:
                        continue

            if "100%" in line or "Bootstrapped 100%" in line:
                last_progress = 100
                animation.show_progress("BOOTSTRAPPING TOR [100%]")
                animation.stop()
                logger.info("Tor bootstrap complete (100%%).")
                return True, "Tor bootstrap complete.", 100

            if time.time() - start_time > TOR_BOOTSTRAP_TIMEOUT:
                animation.stop()
                msg = f"Tor bootstrap timed out after {TOR_BOOTSTRAP_TIMEOUT} seconds."
                logger.warning(msg)
                return False, msg, last_progress

            # Tor process exited before bootstrap
            if tor_state.process.poll() is not None:
                animation.stop()
                msg = "Tor process exited before bootstrap completed."
                logger.warning(msg)
                return False, msg, last_progress

    except Exception as exc:  # pragma: no cover - defensive
        animation.stop()
        logger.exception("Error monitoring Tor bootstrap")
        return False, f"Error monitoring Tor bootstrap: {exc}", last_progress

    animation.stop()
    msg = "Tor bootstrap monitoring ended without reaching 100%."
    logger.warning(msg)
    return False, msg, last_progress


def verify_tor_connection(tor_state):
    """Verify that the SOCKS5 connection routes through Tor.

    Uses requests[socks] via socks5h://127.0.0.1:<PORT> to query
    https://check.torproject.org/api/ip and verifies IsTor == true.

    Returns (verified: bool, message: str).
    """
    if not REQUESTS_AVAILABLE or requests is None:
        msg = "requests[socks] is not installed; cannot verify Tor connectivity."
        logger.error(msg)
        return False, msg

    if tor_state.socks_port is None:
        msg = "No SOCKS5 port configured."
        logger.error(msg)
        return False, msg

    proxies = {"https": f"socks5h://127.0.0.1:{tor_state.socks_port}"}
    try:
        logger.info("Verifying Tor connectivity via %s", TOR_CHECK_ENDPOINT)
        resp = requests.get(
            TOR_CHECK_ENDPOINT, proxies=proxies, timeout=(10, 10)
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("IsTor") is True:
            tor_state.verified = True
            msg = "Tor connectivity verified: traffic routes through Tor."
            logger.info(msg)
            return True, msg
        msg = "Tor check endpoint responded but IsTor is not true."
        logger.warning(msg)
        return False, msg
    except RequestsTimeout:
        msg = "Tor verification timed out."
        logger.error(msg)
        return False, msg
    except RequestsConnectionError as exc:
        msg = f"Tor verification connection error: {exc}"
        logger.error(msg)
        return False, msg
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("Tor verification failed")
        return False, f"Tor verification failed: {exc}"


def stop_temporary_tor(tor_state):
    """Stop only the Tor process started by Charforge and clean up its data dir.

    Never terminates an existing user-managed Tor process.
    """
    if tor_state.process is None:
        logger.info("No temporary Tor process to stop.")
        return
    logger.info("Stopping temporary Tor process (PID %d).", tor_state.process.pid)
    tor_state.cleanup()
    tor_state.process = None
    tor_state.data_dir = None
    tor_state.socks_port = None
    tor_state.verified = False
    logger.info("Temporary Tor process stopped and cleaned up.")


# ── Terminal animation engine ──────────────────────────────────────────

class _AnimationController:
    """Lightweight reusable animation system using carriage returns."""

    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._status = ""
        self._mode = "dots"
        self._start_time = None

    def _animate(self):
        frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠶", "⠾", "⠷", "⠽"]
        dots = 0
        i = 0
        while not self._stop.is_set():
            elapsed = ""
            if self._start_time is not None:
                elapsed = f"  [{int(time.time() - self._start_time)}s]"
            if self._mode == "dots":
                dots = (dots + 1) % 4
                line = f"\r[*] {self._status} {'.' * dots}{elapsed}   "
            elif self._mode == "spinner":
                line = f"\r[*] {self._status} {frames[i % len(frames)]}{elapsed}   "
                i += 1
            elif self._mode == "progress":
                line = f"\r[*] {self._status}{elapsed}   "
            try:
                sys.stdout.write(line)
                sys.stdout.flush()
            except Exception:
                break
            self._stop.wait(0.1)
        try:
            clear = "\r" + " " * (len(self._status) + 40) + "\r"
            sys.stdout.write(clear)
            sys.stdout.flush()
        except Exception:
            pass

    def start(self, status, mode="dots"):
        self._status = status
        self._mode = mode
        self._start_time = time.time()
        self._stop.clear()
        self._thread = threading.Thread(target=self._animate, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def show_progress(self, message):
        """Stop animation and print a progress line."""
        self.stop()
        print(_colour(f"[*] {message}", PURPLE))

    def update(self, status, mode=None):
        self._status = status
        if mode is not None:
            self._mode = mode


_animator = _AnimationController()


def animate_status(status, mode="dots"):
    """Start an animated status line."""
    _animator.start(status, mode=mode)


def show_progress(message):
    """Show a progress line (stops any running animation first)."""
    _animator.stop()
    print(_colour(f"[*] {message}", PURPLE))


def show_success(message):
    """Show a success message."""
    _animator.stop()
    mark = _check_mark()
    print(_colour(f"[+] {mark} {message}", GREEN))


def show_warning(message):
    """Show a warning message."""
    _animator.stop()
    print(_colour(f"[!] {message}", YELLOW))


def show_error(message):
    """Show an error message."""
    _animator.stop()
    print(_colour(f"[-] {message}", RED))


# ── History management ─────────────────────────────────────────────────

def save_history(address, format_status, tor_status, service_status,
                 http_response, duration, result_note):
    """Append a record to onion_history.txt.

    Never overwrites previous history. Handles permission errors gracefully.
    Never records private keys or secrets.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    record = []
    record.append("CHARFORGE ONION HISTORY")
    record.append("=======================")
    record.append("")
    record.append(f"[{timestamp}]")
    record.append("")
    record.append(f"Address: {address}")
    record.append(f"Format: {format_status}")
    record.append(f"Tor Connection: {tor_status}")
    record.append(f"Service Status: {service_status}")
    record.append(f"HTTP Response: {http_response}")
    record.append(f"Duration: {duration} seconds")
    record.append("")
    record.append(f"Result: {result_note}")
    record.append("")
    record.append("")

    try:
        with open(HISTORY_PATH, "a", encoding="utf-8") as history_file:
            history_file.write("\n".join(record))
        logger.info("History record written to %s", HISTORY_PATH)
    except (OSError, PermissionError) as exc:
        logger.error("Failed to write history file: %s", exc)
        show_warning(f"Could not write history file: {exc}")


# ── Privacy disclaimer ─────────────────────────────────────────────────

_tor_disclaimer_seen = False


def show_tor_privacy_disclaimer():
    """Show the Tor privacy disclaimer once per session.

    Returns True if the user confirms, False if they cancel.
    """
    global _tor_disclaimer_seen
    if _tor_disclaimer_seen:
        return True
    _tor_disclaimer_seen = True

    print()
    print(_colour("=== PRIVACY DISCLAIMER ===", LIGHT_VIOLET))
    print(_colour(TOR_PRIVACY_DISCLAIMER, LAVENDER))
    print()
    choice = input(_colour("Continue with Tor verification? (y/N): ", PURPLE))
    if choice is None:
        return False
    return choice.strip().lower() == "y"


# ── Onion verification workflow ────────────────────────────────────────

def _run_onion_workflow():
    """Execute the complete automated Tor-integrated onion workflow.

    Stages:
      1. INITIALIZING
      2. GENERATING
      3. TORRING
      4. BOOTSTRAPPING
      5. CONNECTING
      6. VERIFYING
      7. SAVING
      8. CLEANING UP
      9. COMPLETE

    Returns a dict with the verification result. Workflow state is tracked
    explicitly in ``result`` (generated_address, address_valid, tor_connected,
    tor_process, tor_process_owned, service_status, http_status,
    workflow_error, success). Tor connectivity is never assumed.
    """
    # Explicit workflow state initialized before the try/except/finally block.
    result = {
        "generated_address": None,
        "address_valid": False,
        "address_reason": "",
        "tor_connected": False,
        "tor_process": None,
        "tor_process_owned": False,
        "service_status": "TOR UNAVAILABLE",
        "http_status": "NONE",
        "workflow_error": "",
        "duration": 0.0,
        "result_note": "",
        "success": False,
    }

    tor_state = TorState()
    start_time = time.time()

    def _fail(message, service="TOR UNAVAILABLE", http="NONE"):
        """Record a failure, persist history, and return the result dict."""
        result["workflow_error"] = message
        result["service_status"] = service
        result["http_status"] = http
        result["result_note"] = message
        result["success"] = False
        duration = f"{time.time() - start_time:.1f}"
        save_history(
            result["generated_address"] or "N/A",
            "VALID" if result["address_valid"] else "INVALID",
            "CONNECTED" if result["tor_connected"] else "DISCONNECTED",
            service, http, duration, message,
        )
        if not tor_state.existing_tor:
            stop_temporary_tor(tor_state)
        return result

    try:
        # ── Privacy disclaimer ──
        if not show_tor_privacy_disclaimer():
            show_warning("Tor verification cancelled by user.")
            result["result_note"] = "Tor verification cancelled by user."
            result["success"] = False
            return result

        # ── 1. INITIALIZING ──
        _init_logging()
        logger.info("Application startup: onion workflow initiated.")
        animate_status("INITIALIZING", mode="spinner")
        time.sleep(0.4)
        _animator.stop()
        show_success("INITIALIZING ............. DONE")
        logger.info("Initialization complete.")

        # ── 2. GENERATING ──
        animate_status("GENERATING Ed25519 key pair", mode="spinner")
        address = generate_onion()
        _animator.stop()
        is_valid, reason = validate_onion_address(address)
        result["generated_address"] = address
        result["address_valid"] = is_valid
        result["address_reason"] = reason
        show_success(f"GENERATING ............... DONE  ({address})")
        logger.info("Generated onion address: %s (valid=%s)", address, is_valid)

        if not is_valid:
            _animator.stop()
            show_error(f"Address validation failed: {reason}")
            return _fail(
                f"Invalid address: {reason}",
                service="INVALID ADDRESS",
                http="NONE",
            )

        # ── 3. TORRING ──
        animate_status("TORRING - checking Tor installation", mode="spinner")
        tor_found, tor_path, tor_msg = detect_tor_installation()
        if not tor_found:
            _animator.stop()
            show_error(f"TORRING .................. {tor_msg}")
            return _fail(tor_msg)

        # Check for existing verified Tor
        animate_status("TORRING - checking existing Tor endpoint", mode="spinner")
        existing_verified, existing_port, existing_msg = detect_existing_tor()
        if existing_verified:
            tor_state.socks_port = existing_port
            tor_state.existing_tor = True
            tor_state.verified = True
            result["tor_process_owned"] = False
            result["tor_process"] = None
            _animator.stop()
            show_success(f"TORRING .................. REUSED  (port {existing_port})")
            logger.info("Reusing existing Tor on port %d", existing_port)
        else:
            _animator.stop()
            show_warning(f"TORRING .................. {existing_msg}")
            # Start temporary Tor (owned by Charforge)
            animate_status("TORRING - starting temporary Tor", mode="spinner")
            started, start_msg = start_temporary_tor(tor_state)
            _animator.stop()
            if not started:
                show_error(f"TORRING .................. {start_msg}")
                return _fail(f"Tor startup failed: {start_msg}")
            result["tor_process_owned"] = True
            result["tor_process"] = tor_state.process
            show_success(f"TORRING .................. STARTED  (port {tor_state.socks_port})")

        # ── 4. BOOTSTRAPPING ──
        # wait_for_tor_bootstrap owns the single animation controller (_animator).
        # Do not pre-start a separate bootstrap animation here.
        if not tor_state.existing_tor:
            boot_ok, boot_msg, boot_pct = wait_for_tor_bootstrap(tor_state)
            if not boot_ok:
                show_error(f"BOOTSTRAPPING ............ FAILED  ({boot_msg})")
                return _fail(f"Bootstrap failed: {boot_msg}")
            show_success(f"BOOTSTRAPPING ............ DONE  [{boot_pct}%]")
        else:
            _animator.stop()
            show_success("BOOTSTRAPPING ............ DONE  (existing Tor)")

        # ── 5. CONNECTING ──
        animate_status("CONNECTING - verifying SOCKS5 through Tor", mode="spinner")
        conn_ok, conn_msg = verify_tor_connection(tor_state)
        _animator.stop()
        if not conn_ok:
            show_error(f"CONNECTING ............... FAILED  ({conn_msg})")
            return _fail(f"Tor verification failed: {conn_msg}")
        result["tor_connected"] = True
        tor_state.verified = True
        show_success(f"CONNECTING ............... ESTABLISHED  ({conn_msg})")

        # ── 6. VERIFYING ──
        animate_status("VERIFYING - reaching onion service via Tor", mode="spinner")
        service_status, http_status, verify_note = verify_onion_service(
            address, tor_state.socks_port
        )
        _animator.stop()
        result["service_status"] = service_status
        result["http_status"] = http_status
        show_success(f"VERIFYING ................ {service_status}  ({http_status})")
        logger.info("Onion verification: %s - %s", service_status, http_status)

        # ── 7. SAVING ──
        animate_status("SAVING - writing history record", mode="spinner")
        result["duration"] = time.time() - start_time
        if service_status == "VALID AND REACHABLE":
            result_note = (
                f"Valid v3 address generated and reachable via Tor. "
                f"HTTP response: {http_status}."
            )
            result["success"] = True
        elif service_status == "VALID BUT UNREACHABLE":
            result_note = (
                "Valid v3 address generated. Tor connectivity verified, but no "
                "reachable onion service detected at this address."
            )
            result["success"] = True  # valid address; service reachability is separate
        elif service_status == "VALID BUT TIMED OUT":
            result_note = (
                "Valid v3 address generated. Onion service request timed out; "
                "this does not conclusively prove the service does not exist."
            )
            result["success"] = True
        elif service_status == "TOR UNAVAILABLE":
            result_note = "Valid v3 address generated. Tor connectivity could not be verified."
            result["success"] = False
        else:
            result_note = verify_note
            result["success"] = False
        result["result_note"] = result_note
        save_history(
            result["generated_address"],
            "VALID" if result["address_valid"] else "INVALID",
            "CONNECTED" if result["tor_connected"] else "DISCONNECTED",
            service_status,
            http_status,
            f"{result['duration']:.1f}",
            result_note,
        )
        _animator.stop()
        show_success("SAVING ................... DONE")

        # ── 8. CLEANING UP ──
        animate_status("CLEANING UP - stopping temporary Tor", mode="spinner")
        if not tor_state.existing_tor:
            stop_temporary_tor(tor_state)
        _animator.stop()
        show_success("CLEANING UP .............. DONE")

        # ── 9. COMPLETE ──
        # Use Unicode-safe printing and ASCII fallback borders so the workflow
        # never crashes on consoles with limited encodings (e.g. cp1252).
        box = "═" if _can_encode("═") else "="
        _print_safe()
        _print_safe(_colour(box * 65, DEEP_VIOLET))
        _print_safe(_colour(
            f"  COMPLETE  -  Tor v3 onion: {result['generated_address']}", BOLD + LIGHT_VIOLET
        ))
        _print_safe(_colour(
            f"  Format: {'valid v3' if result['address_valid'] else 'invalid'}  "
            f"|  Tor: {'connected' if result['tor_connected'] else 'unavailable'}  "
            f"|  Service: {result['service_status']}", GREY,
        ))
        _print_safe(_colour(
            f"  Duration: {result['duration']:.1f}s  |  History: {HISTORY_PATH.name}",
            GREY,
        ))
        _print_safe(_colour(box * 65, DEEP_VIOLET))
        _print_safe()

    except KeyboardInterrupt:
        _animator.stop()
        show_error("Workflow interrupted by Ctrl+C.")
        logger.warning("Onion workflow interrupted by user (KeyboardInterrupt).")
        result["workflow_error"] = "Workflow interrupted by user."
        result["result_note"] = "Workflow interrupted by user."
        result["success"] = False
        # Persist the failure record accurately, then clean up.
        _fail("Workflow interrupted by user.", service=result["service_status"])
        raise
    except Exception as exc:  # pragma: no cover - defensive
        _animator.stop()
        logger.exception("Unexpected error in onion workflow")
        result["workflow_error"] = f"Unexpected error: {exc}"
        result["result_note"] = f"Unexpected error: {exc}"
        result["success"] = False
        show_error(f"Unexpected error: {exc}")
        # Persist history even on unexpected failure, then clean up.
        _fail(result["workflow_error"])
    finally:
        # Ensure cleanup even on unexpected paths (idempotent).
        if not tor_state.existing_tor and tor_state.process is not None:
            stop_temporary_tor(tor_state)

    logger.info("Onion workflow completed.")
    return result


def verify_onion_service(address, socks_port):
    """Attempt to reach the generated onion address via the Tor SOCKS5 proxy.

    Returns (service_status, http_response, note).
    """
    if not REQUESTS_AVAILABLE or requests is None:
        return "TOR UNAVAILABLE", "NONE", "requests[socks] is not installed."

    url = f"http://{address}"
    proxies = {"https": f"socks5h://127.0.0.1:{socks_port}"}
    try:
        logger.info("Verifying onion service: %s via %s", url, proxies["https"])
        resp = requests.get(
            url, proxies=proxies, timeout=(10, 10), allow_redirects=False
        )
        logger.info("Onion service HTTP response: %d", resp.status_code)
        return "VALID AND REACHABLE", str(resp.status_code), f"HTTP {resp.status_code}"
    except RequestsTimeout:
        logger.warning("Onion service request timed out: %s", url)
        return "VALID BUT TIMED OUT", "TIMEOUT", "Request exceeded the configured timeout."
    except RequestsConnectionError as exc:
        logger.warning("Onion service unreachable: %s (%s)", url, exc)
        return "VALID BUT UNREACHABLE", "NONE", f"Connection error: {exc}"
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("Onion verification error")
        return "VALID BUT UNREACHABLE", "NONE", f"Verification error: {exc}"


# ── Output presentation (preserved, updated with violet theme) ─────────

def present_output(result, url=None, disclaimer=None):
    """Display a generated value, copy it, and optionally show a disclaimer."""
    print(f"\n{GREEN}Generated:{RESET}")
    if url is not None and hyperlinks_supported():
        _print_hyperlink_line(format_hyperlink(url, result), result)
    else:
        _print_plain(result)

    if copy_to_clipboard(result):
        print(f"{GREEN}[{_check_mark()}] Copied to clipboard!{RESET}")
    else:
        print(f"{YELLOW}[!] Clipboard unavailable. Please copy the generated output manually.{RESET}")

    if disclaimer:
        print(f"\n{disclaimer}\n")


# ── Menu (violet theme, five options preserved) ────────────────────────

def menu():
    print()
    print(_colour(f"{BOLD}[1] Random characters{RESET}", DEEP_VIOLET))
    print(_colour(f"{BOLD}[2] Generate Onion Address{RESET}", PURPLE))
    print(_colour(f"{BOLD}[3] Custom random{RESET}", DEEP_VIOLET))
    print(_colour(f"{BOLD}[4] Generate Magnet Link{RESET}", DEEP_VIOLET))
    print(_colour(f"{BOLD}[5] Exit{RESET}", DEEP_VIOLET))
    print()


def read_line(prompt):
    try:
        return input(prompt)
    except EOFError:
        print()
        return None
    except UnicodeError:
        print()
        return None


def _run():
    """Run the interactive menu loop."""
    show_banner()

    while True:
        menu()
        choice = read_line(_colour(f"{PURPLE}Select option: {RESET}", PURPLE))
        if choice is None:
            print(_colour(f"{GREEN}Exiting...{RESET}", GREEN))
            break
        choice = choice.strip()

        if choice == "1":
            print(_colour("[+] Generating...", GREEN))
            result = generate_random()
            present_output(result)
        elif choice == "2":
            print(_colour("[+] Generating Tor v3 onion address...", PURPLE))
            workflow_result = _run_onion_workflow()
            address = workflow_result.get("generated_address")
            if address:
                # Clipboard copy is preserved; no contradictory fallback disclaimer.
                if copy_to_clipboard(address):
                    print(_colour(f"[{_check_mark()}] Copied to clipboard!", GREEN))
                else:
                    print(_colour(
                        "[!] Clipboard unavailable. Please copy the generated output manually.",
                        YELLOW,
                    ))
            print(_colour(workflow_result.get("result_note", ""), GREY))
        elif choice == "3":
            prefix = read_line(_colour(f"{PURPLE}Enter prefix: {RESET}", PURPLE))
            if prefix is None:
                print(_colour(f"{GREEN}Exiting...{RESET}", GREEN))
                break
            prefix = prefix.strip()
            if len(prefix) > TOTAL_LENGTH:
                print(_colour(
                    f"[!] Prefix must be {TOTAL_LENGTH} characters or fewer.{RESET}", RED
                ))
                continue
            print(_colour("[+] Generating...", GREEN))
            result = generate_custom(prefix)
            present_output(result)
        elif choice == "4":
            print(_colour("[+] Generating...", GREEN))
            result = generate_magnet()
            present_output(result, url=result, disclaimer=MAGNET_DISCLAIMER)
        elif choice == "5":
            print(_colour(f"{GREEN}Exiting...{RESET}", GREEN))
            break
        else:
            print(_colour("Invalid option!", RED))
            continue

        again = read_line(_colour(f"{PURPLE}Generate another? (y/N): {RESET}", PURPLE))
        if again is None or again.strip().lower() != "y":
            print(_colour(f"{GREEN}Exiting...{RESET}", GREEN))
            break
        print()


def main():
    """Run the Charforge menu, exiting gracefully on EOF or interruption."""
    try:
        _run()
    except KeyboardInterrupt:
        print(f"\n{GREEN}Exiting...{RESET}")


if __name__ == "__main__":
    main()
