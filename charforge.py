"""Charforge - lightweight random string, Tor v3 onion, custom and magnet generator."""

import base64
import hashlib
import os
import secrets
import shutil
import string
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"

TOTAL_LENGTH = 56
ALPHANUMERIC = string.ascii_letters + string.digits
TOR_V3_VERSION = 0x03
ONION_CHECKSUM_PREFIX = b".onion checksum"

BANNER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "banner.txt")

ONION_DISCLAIMER = (
    "Charforge generates a fresh, random, structurally valid Tor v3 onion address using "
    "an Ed25519 key pair. The address is not verified, and there is no guarantee that "
    "a service exists at it or that it is reachable. Charforge does not connect to Tor "
    "and does not visit or inspect onion services. Use Tor Browser and exercise caution "
    "when visiting unknown onion addresses."
)

MAGNET_DISCLAIMER = (
    "Charforge generates synthetic BitTorrent magnet URIs using randomly generated "
    "infohashes. These identifiers are not associated with verified torrent content and "
    "may not resolve to any actual torrent. Charforge does not download or retrieve content."
)


def _print_plain(value):
    try:
        print(value)
    except UnicodeEncodeError:
        print(value.encode("ascii", "replace").decode("ascii"))


def _print_hyperlink_line(hyperlink, plain_value):
    try:
        print(hyperlink)
    except UnicodeEncodeError:
        _print_plain(plain_value)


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
        print(f"{YELLOW}[!] banner.txt was not found or could not be read. Continuing without the banner.{RESET}")
        return
    _print_plain(f"{GREEN}{banner}{RESET}")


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


def copy_to_clipboard(text):
    """Copy text to the clipboard, returning True only on confirmed success."""
    if not isinstance(text, str):
        return False

    try:
        import pyperclip

        pyperclip.copy(text)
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

    # Try each available native backend in order; report failure only when none work.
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
        "iTerm.app",
        "WezTerm",
        "vscode",
        "Hyper",
        "kitty",
        "Ghostty",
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


def menu():
    print()
    print(f"{GREEN}[1] Random characters{RESET}")
    print(f"{GREEN}[2] Random + .onion{RESET}")
    print(f"{GREEN}[3] Custom random{RESET}")
    print(f"{GREEN}[4] Magnet generator{RESET}")
    print(f"{GREEN}[5] Exit{RESET}")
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
        choice = read_line(f"{GREEN}Select option: {RESET}")
        if choice is None:
            print(f"{GREEN}Exiting...{RESET}")
            break
        choice = choice.strip()

        if choice == "1":
            print("[+] Generating...")
            result = generate_random()
            present_output(result)
        elif choice == "2":
            print("[+] Generating...")
            result = generate_onion()
            present_output(result, url="https://" + result, disclaimer=ONION_DISCLAIMER)
        elif choice == "3":
            prefix = read_line(f"{GREEN}Enter prefix: {RESET}")
            if prefix is None:
                print(f"{GREEN}Exiting...{RESET}")
                break
            prefix = prefix.strip()
            if len(prefix) > TOTAL_LENGTH:
                print(f"{RED}[!] Prefix must be {TOTAL_LENGTH} characters or fewer.{RESET}\n")
                continue
            print("[+] Generating...")
            result = generate_custom(prefix)
            present_output(result)
        elif choice == "4":
            print("[+] Generating...")
            result = generate_magnet()
            present_output(result, url=result, disclaimer=MAGNET_DISCLAIMER)
        elif choice == "5":
            print(f"{GREEN}Exiting...{RESET}")
            break
        else:
            print(f"{GREEN}Invalid option!{RESET}\n")
            continue

        again = read_line(f"{GREEN}Generate another? (y/N): {RESET}")
        if again is None or again.strip().lower() != "y":
            print(f"{GREEN}Exiting...{RESET}")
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