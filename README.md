<p align="center">
  <img src="banner.png" alt="Charforge" width="100%">
</p>
<br/>

# Charforge

Charforge is a lightweight Python command-line utility for generating random identifiers. It can create 56-character alphanumeric strings, syntactically valid Tor v3 onion addresses, custom-prefix strings, and synthetic BitTorrent magnet URIs.

All generation is local and offline. Nothing is uploaded. Charforge does not connect to Tor or any external service unless you explicitly use the onion verification workflow.

## Features

- **Random characters** — 56 alphanumeric characters using a cryptographically secure random source.
- **Random + `.onion`** — a fresh, structurally valid Tor v3 address: a 56-character Base32 hostname derived from a new Ed25519 key pair, followed by `.onion`. Includes automated Tor detection, optional temporary Tor startup, bootstrap monitoring, SOCKS5 verification, and onion-service reachability checking.
- **Custom random** — a user-supplied prefix padded with random characters so the total length is exactly 56.
- **Magnet generator** — a synthetic BitTorrent v1 magnet URI containing a fresh 40-character hexadecimal SHA-1-style infohash (20 random bytes).
- **Automatic clipboard copying** — every successful generation is copied to the clipboard, with a visible success or failure notification.
- **OSC 8 terminal hyperlinks** — onion addresses and magnet URIs can be rendered as clickable links in compatible terminals (Ctrl+Click to open). Unsupported terminals show ordinary text.
- **Violet terminal theme** — Onion Browser-inspired violet palette applied consistently across banner, menu, output, animations, and status messages.
- **Secure by default** — uses Python's `secrets` for random generation and `cryptography`'s secure Ed25519 key generation for Tor v3 addresses; never the insecure `random` module.
- **Lightweight** — minimal dependencies; no GUI, network access (unless verifying), accounts, or tracking.

## Requirements

- Python 3.9 or newer.
- `cryptography` is required for Tor v3 onion key generation.
- `requests[socks]` is required for Tor SOCKS5 connectivity verification.
- `pyperclip` is an optional preferred clipboard backend; native fallbacks (`clip.exe`, `pbcopy`, `wl-copy`, `xclip`) are used when it is unavailable.

Install the dependencies:

```bash
pip install -r requirements.txt
```

To install only the required dependencies:

```bash
pip install cryptography requests[socks]
```

## Kali Linux Installation

```bash
sudo apt update
sudo apt install tor
python3 -m pip install -r requirements.txt
```

If global pip installation is restricted, use a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Charforge can start a temporary user-level Tor process when Tor is installed and permissions allow. A valid generated address is not automatically an active onion service. Tor connectivity and onion-service availability are different things — a randomly generated v3 address will normally have no corresponding hosted service.

## Usage

Run the application from the repository directory:

```bash
python charforge.py
```

The menu offers:

1. **Random characters** — generates a 56-character alphanumeric string.
2. **Generate Onion Address** — generates a fresh Tor v3 address and automatically manages the Tor verification workflow (detection, connection, bootstrap, verification, history, cleanup).
3. **Custom random** — prompts for a prefix. The prefix is preserved and random characters fill the remainder so the total is exactly 56 characters. An empty prefix produces 56 random characters. A prefix longer than 56 characters is rejected with an error.
4. **Generate Magnet Link** — generates a fresh `magnet:?xt=urn:btih:<40 hex>` URI.
5. **Exit** — quits the application.

After each generation the result is displayed, copied to the clipboard, and a confirmation is shown. Answer `y` at the "Generate another?" prompt to generate again without restarting; anything else exits.

## Tor v3 Onion Address Generation

Option 2 generates a syntactically valid Tor v3 address through an automated workflow:

1. **INITIALIZING** — logging and workflow setup.
2. **GENERATING** — a fresh Ed25519 key pair is generated; the public key is used to construct the address.
3. **TORRING** — Tor installation is detected; an existing verified Tor endpoint is reused if available; otherwise a temporary Tor process is started.
4. **BOOTSTRAPPING** — temporary Tor bootstrap progress is monitored until 100% (timeout: 120 seconds).
5. **CONNECTING** — SOCKS5 connectivity is verified through `https://check.torproject.org/api/ip` (must return `IsTor == true`).
6. **VERIFYING** — the generated onion address is contacted through the Tor SOCKS5 proxy.
7. **SAVING** — the result is appended to `onion_history.txt`.
8. **CLEANING UP** — any temporary Tor process started by Charforge is stopped.
9. **COMPLETE** — final result is displayed.

### Address construction algorithm

1. Generate a fresh Ed25519 private key (`cryptography.hazmat.primitives.asymmetric.ed25519`).
2. Extract the raw 32-byte public key.
3. Set `version_byte = b"\x03"`.
4. Calculate `SHA3-256(b".onion checksum" + public_key + version_byte)`.
5. Take the first two checksum bytes.
6. Construct: `public_key + checksum + version_byte` (exactly 35 bytes).
7. Base32-encode the result.
8. Convert to lowercase.
9. Remove trailing Base32 padding.
10. Append `.onion`.

The hostname is exactly 56 Base32 characters (a-z, 2-7). The full address is exactly 62 characters including `.onion`.

### Validation

- Exactly 56 Base32 characters before `.onion`.
- Only lowercase letters a-z and digits 2-7.
- Correct v3 checksum.
- Correct version byte (0x03).
- Exactly 62 characters including `.onion`.
- Cryptographically secure key generation (never Python's `random` module).

### Important limitations

- This feature generates valid-format onion identities. It does not automatically deploy or host an onion service.
- A randomly generated Ed25519 onion address will normally have no corresponding hosted onion service.
- Do not continuously generate addresses until one becomes reachable.
- Generate one address per operation, verify it, save the result, and finish.
- Charforge does not print or store private keys.

## Privacy Disclaimer

Before the first Tor verification session, Charforge displays:

> Charforge will temporarily use the Tor network for onion verification. Connections routed through Tor may be visible to Tor infrastructure. Charforge will not intentionally route unrelated system traffic through this temporary connection. Existing Tor sessions will not be terminated.

You must confirm to continue. The decision is remembered for the remainder of the session. If you cancel, the application returns to the main menu without generating an address or starting Tor.

## Automatic Tor Management

Charforge automatically handles the complete Tor workflow:

- **Installation detection** — checks for the `tor` executable on Linux, Windows, and macOS.
- **Existing Tor reuse** — checks common SOCKS5 ports (9050, 9150) and verifies the endpoint routes through Tor via `check.torproject.org`. Existing user-managed Tor processes are never terminated.
- **Temporary Tor startup** — if no verified endpoint exists and Tor is installed, Charforge starts a temporary Tor process with a dedicated data directory and local SOCKS port.
- **Bootstrap monitoring** — watches Tor output for bootstrap progress up to 100%, with a 120-second timeout.
- **SOCKS5 verification** — uses `requests[socks]` via `socks5h://127.0.0.1:<PORT>` to verify `IsTor == true`.
- **Cleanup** — temporary Tor processes are stopped and their data directories removed, even on errors or Ctrl+C.

Charforge never falls back to direct internet connectivity and never terminates user-managed Tor processes.

## History File

Automatically created at `onion_history.txt` in the same directory as `charforge.py`. Each onion generation event appends a record:

```text
CHARFORGE ONION HISTORY
=======================

[2026-12-31 23:10:00]

Address: <GENERATED_ADDRESS>
Format: VALID
Tor Connection: CONNECTED
Service Status: UNREACHABLE
HTTP Response: NONE
Duration: 12.4 seconds

Result: Valid v3 address generated. No reachable onion service detected.
```

Records are appended, never overwritten. Private keys and secrets are never recorded.

## Log File

Automatically created at `charforge.log` in the same directory as `charforge.py`. Uses Python's `logging` module with a `RotatingFileHandler` (2 MB max, 3 backups). Log format:

`%(asctime)s | %(levelname)s | %(message)s`

Logs application startup/shutdown, onion generation, validation, Tor detection, bootstrap progress, SOCKS5 verification, onion verification, HTTP responses, timeouts, exceptions, and cleanup. Private keys and sensitive environment variables are never logged.

## Terminal Compatibility and Hyperlinks

When stdout is an interactive terminal that supports OSC 8 hyperlinks, onion addresses and magnet URIs are displayed as clickable links. Onion links use an `https://` destination pointing at the generated address, and magnet links use the complete magnet URI as the target. The generated value remains the visible text and is never truncated or altered.

Hyperlink support depends on the terminal. Windows Terminal, modern Linux terminals, and several popular terminals support it. If support is unavailable or disabled, the generated value is printed as normal readable text.

Force behavior with the environment variable:

- `CHARFORGE_HYPERLINKS=1` — force hyperlinks.
- `CHARFORGE_HYPERLINKS=0` — disable hyperlinks and print plain text.

## Testing

From the repository root, run the automated suite with:

```bash
python -m unittest discover -s tests -v
```

The suite covers Tor v3 structure, checksums, and freshness; random, custom, and magnet generation; clipboard success, failure, and fallbacks; OSC 8 formatting and overrides; Tor installation/existing detection; temporary Tor startup and cleanup; bootstrap monitoring; SOCKS5 verification; onion service verification (reachable, timeout, unreachable); history file creation and append behavior; log creation; privacy disclaimer; menu behavior; invalid input; EOF; and KeyboardInterrupt handling. Tests do not contact the internet, Tor, trackers, peers, or any external service.

## Notes and limitations

- Generated onion addresses are structurally valid Tor v3 addresses, but they are not verified and do not imply that a service exists, is reachable, or is hosted by anyone.
- Charforge does not connect to Tor unless you use the onion verification workflow (option 2).
- Charforge does not contact trackers or peers, validate destinations, download content, or automatically open links.
- Tor v3 generation requires the `cryptography` package.
- Tor verification requires `requests[socks]`.
- If `banner.txt` is missing or unreadable, Charforge prints a warning and continues without the banner.
- If clipboard support is unavailable, the output is still displayed and the application continues.
- OSC 8 hyperlink rendering is terminal-dependent; plain-text fallback is always available.
- Temporary Tor processes are cleaned up on completion, failure, and Ctrl+C.

## Project layout

```text
Charforge/
├── charforge.py
├── banner.txt
├── banner.png
├── LICENSE
├── README.md
├── requirements.txt
├── onion_history.txt     (created automatically on first onion generation)
├── charforge.log         (created automatically on first onion generation)
└── tests/
    ├── __init__.py
    └── test_charforge.py
```
