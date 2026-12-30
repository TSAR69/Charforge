<p align="center">
  <img src="banner.png" alt="Charforge" width="100%">
</p>
<br/>

# Charforge

Charforge is a lightweight Python command-line utility for generating random identifiers. It can create 56-character alphanumeric strings, syntactically valid Tor v3 onion addresses, custom-prefix strings, and synthetic BitTorrent magnet URIs.

All generation is local and offline. Nothing is uploaded, and Charforge does not connect to Tor or any external service.

## Features

- **Random characters** — 56 alphanumeric characters using a cryptographically secure random source.
- **Random + `.onion`** — a fresh, structurally valid Tor v3 address: a 56-character Base32 hostname derived from a new Ed25519 key pair, followed by `.onion`. The address is not verified, and no service is guaranteed to exist at it.
- **Custom random** — a user-supplied prefix padded with random characters so the total length is exactly 56.
- **Magnet generator** — a synthetic BitTorrent v1 magnet URI containing a fresh 40-character hexadecimal SHA-1-style infohash (20 random bytes).
- **Automatic clipboard copying** — every successful generation is copied to the clipboard, with a visible success or failure notification.
- **OSC 8 terminal hyperlinks** — onion addresses and magnet URIs can be rendered as clickable links in compatible terminals (Ctrl+Click to open). Unsupported terminals show ordinary text.
- **Secure by default** — uses Python's `secrets` for random generation and `cryptography`'s secure Ed25519 key generation for Tor v3 addresses; never the insecure `random` module.
- **Lightweight** — one small cryptographic dependency plus the standard library; no GUI, network access, accounts, or tracking.

## Requirements

- Python 3.9 or newer.
- `cryptography` is required for Tor v3 onion key generation and is listed in `requirements.txt`.
- Clipboard support comes from native tools:
  - Windows: `clip.exe` (or an available clipboard API/command)
  - macOS: `pbcopy`
  - Linux: `wl-copy` (Wayland) or `xclip` (X11)

Optional: `pyperclip` is preferred when installed and is listed in `requirements.txt`. It is not required; native fallbacks are used when it is unavailable or fails.

```bash
pip install pyperclip
```

## Installation

```bash
git clone https://github.com/TSAR69/Charforge.git
cd Charforge
```

Install the dependencies. `cryptography` is required; `pyperclip` is an optional preferred clipboard backend:

```bash
pip install -r requirements.txt
```

To install only the required dependency:

```bash
pip install cryptography
```

## Usage

Run the application from the repository directory:

```bash
python charforge.py
```

The menu offers:

1. **Random characters** — generates a 56-character alphanumeric string.
2. **Random + .onion** — generates a fresh, structurally valid Tor v3 address: a 56-character Base32 hostname derived from a new Ed25519 key pair, plus `.onion`. The address is not verified, and no service is guaranteed to exist at it.
3. **Custom random** — prompts for a prefix. The prefix is preserved and random characters fill the remainder so the total is exactly 56 characters. An empty prefix produces 56 random characters. A prefix longer than 56 characters is rejected with an error.
4. **Magnet generator** — generates a fresh `magnet:?xt=urn:btih:<40 hex>` URI.
5. **Exit** — quits the application.

After each generation the result is displayed, copied to the clipboard, and a confirmation is shown. Answer `y` at the "Generate another?" prompt to generate again without restarting; anything else exits.

Example custom generation:

```text
Enter prefix: CHAR
Generated:
CHAR8K2mN7xQ4pL9vR3dT6yH1wB5cF8jM2zG7nP4qX9sD6kV3rT5bY7Z
```

Generated values are random on every run and are not reused.

## Tor v3 onion addresses

Option 2 no longer generates a random alphanumeric string with a `.onion` suffix. That older style produced only a formatted string: it was not a valid Tor v3 address and contained no cryptographic key or checksum.

Charforge now generates a syntactically valid Tor v3 address:

1. Generate a fresh Ed25519 key pair.
2. Extract the raw 32-byte public key.
3. Compute the checksum as `SHA3-256(".onion checksum" + public_key + 0x03)` and take the first two bytes.
4. Concatenate the 32-byte public key, the 2-byte checksum, and the 1-byte version `0x03` (35 bytes total).
5. Base32-encode the 35 bytes, lowercase the result, and append `.onion`.

The hostname is exactly 56 characters from the Base32 alphabet `a-z` and `2-7`. A valid v3 address is structurally correct, but it is not proof that a service exists: the key is random, Charforge does not connect to Tor, and it does not verify, visit, or inspect any onion service. Use Tor Browser and exercise caution when visiting unknown addresses.

## Clipboard behavior

- The complete generated value (including any prefix) is copied.
- On success, Charforge prints `[✓] Copied to clipboard!` (or `[+] Copied to clipboard!` when the terminal encoding cannot represent the check mark).
- If no clipboard backend is available, Charforge prints a warning and continues; it never claims a copy succeeded when it did not.
- Clipboard failures do not terminate the application.

## Terminal compatibility and hyperlinks

When stdout is an interactive terminal that supports OSC 8 hyperlinks, onion addresses and magnet URIs are displayed as clickable links. Onion links use an `https://` destination pointing at the generated address, and magnet links use the complete magnet URI as the target. The generated value remains the visible text and is never truncated or altered. Use Ctrl+Click to open a link with the terminal's configured handler; Charforge does not launch links automatically.

Hyperlink support depends on the terminal and terminal emulator. Windows Terminal, modern Linux terminals, and several popular terminals support it. If support is unavailable or disabled, the generated value is printed as normal readable text and no broken escape sequences are emitted. Clipboard copying still works.

You can force the behavior with the environment variable:

- `CHARFORGE_HYPERLINKS=1` — force hyperlinks.
- `CHARFORGE_HYPERLINKS=0` — disable hyperlinks and print plain text.

## Disclaimers

**Onion addresses**

Charforge generates a fresh, random, structurally valid Tor v3 onion address using an Ed25519 key pair. The address is not verified, and there is no guarantee that a service exists at it or that it is reachable. Charforge does not connect to Tor and does not visit or inspect onion services. Use Tor Browser and exercise caution when visiting unknown onion addresses.

A valid v3 structure does not mean a service is running, reachable, or owned by anyone. Charforge does not contact Tor, verify addresses, or access the dark web.

**Magnet URIs**

Charforge generates synthetic BitTorrent magnet URIs using randomly generated infohashes. These identifiers are not associated with verified torrent content and may not resolve to any actual torrent. Charforge does not download or retrieve content.

A generated magnet URI is not a promise that content exists, is available, or is legal. Charforge does not connect to trackers, peers, or any network service and does not open or download torrents.

Users are responsible for how they use any generated identifier and for complying with the laws and policies of their jurisdiction and network.

## Testing

From the repository root, run the automated suite with:

```bash
python -m unittest discover -s tests -v
```

The suite covers Tor v3 structure, checksums, and freshness; random, custom, and magnet generation; clipboard success, failure, missing backends, and non-string input; OSC 8 formatting, overrides, and plain-text fallback; menu behavior; invalid input; EOF; KeyboardInterrupt; missing banners; and application-level clipboard failures. Tests do not contact the internet, Tor, trackers, peers, or any external service.

## Notes and limitations

- Generated onion addresses are structurally valid Tor v3 addresses, but they are not verified and do not imply that a service exists, is reachable, or is hosted by anyone.
- Charforge does not connect to Tor, contact trackers or peers, validate destinations, download content, or automatically open links.
- Tor v3 generation requires the `cryptography` package (install `requirements.txt`).
- If `banner.txt` is missing or unreadable, Charforge prints a warning and continues without the banner.
- If clipboard support is unavailable, the output is still displayed and the application continues.
- OSC 8 hyperlink rendering is terminal-dependent; plain-text fallback is always available.

## Project layout

```text
Charforge/
├── charforge.py
├── banner.txt
├── banner.png
├── README.md
├── requirements.txt
└── tests/
    ├── __init__.py
    └── test_charforge.py
```