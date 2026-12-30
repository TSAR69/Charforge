<p align="center">
  <img src="banner.png" alt="Charforge" width="100%">
</p>
<br/>

# Charforge

Charforge is a lightweight Python command-line utility for generating random identifiers. It can create 56-character alphanumeric strings, `.onion`-format addresses, custom-prefix strings, and synthetic BitTorrent magnet URIs.

All generation is local and offline. Nothing is uploaded, validated, or connected to.

## Features

- **Random characters** — 56 alphanumeric characters using a cryptographically secure random source.
- **Random + `.onion`** — 56 lowercase alphanumeric characters followed by `.onion`, with a disclaimer that the result is not a verified onion service.
- **Custom random** — a user-supplied prefix padded with random characters so the total length is exactly 56.
- **Magnet generator** — a synthetic BitTorrent v1 magnet URI containing a fresh 40-character hexadecimal SHA-1-style infohash (20 random bytes).
- **Automatic clipboard copying** — every successful generation is copied to the clipboard, with a visible success or failure notification.
- **OSC 8 terminal hyperlinks** — onion addresses and magnet URIs can be rendered as clickable links in compatible terminals (Ctrl+Click to open). Unsupported terminals show ordinary text.
- **Secure by default** — uses Python's `secrets` module for all random generation, never the insecure `random` module.
- **Lightweight** — standard library only by default, no GUI, network access, accounts, or tracking.

## Requirements

- Python 3.8 or newer.
- The application runs with the standard library alone; no third-party package is required.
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

Optional but recommended, to enable the preferred clipboard backend (the app still works without it using native tools):

```bash
pip install -r requirements.txt
```

## Usage

Run the application from the repository directory:

```bash
python charforge.py
```

The menu offers:

1. **Random characters** — generates a 56-character alphanumeric string.
2. **Random + .onion** — generates a 56-character lowercase hostname and appends `.onion`.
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

## Clipboard behavior

- The complete generated value (including any prefix) is copied.
- On success, Charforge prints `[✓] Copied to clipboard!` (or `[+] Copied to clipboard!` when the terminal encoding cannot represent the check mark).
- If no clipboard backend is available, Charforge prints a warning and continues; it never claims a copy succeeded when it did not.
- Clipboard failures do not terminate the application.

## Terminal compatibility and hyperlinks

When stdout is an interactive terminal that supports OSC 8 hyperlinks, onion addresses and magnet URIs are displayed as clickable links. The generated value remains the visible text and is never truncated or altered. Use Ctrl+Click to open a link with the terminal's configured handler; Charforge does not launch links automatically.

Hyperlink support depends on the terminal and terminal emulator. Windows Terminal, modern Linux terminals, and several popular terminals support it. If support is unavailable or disabled, the generated value is printed as normal readable text and no broken escape sequences are emitted. Clipboard copying still works.

You can force the behavior with the environment variable:

- `CHARFORGE_HYPERLINKS=1` — force hyperlinks.
- `CHARFORGE_HYPERLINKS=0` — disable hyperlinks and print plain text.

## Disclaimers

**Onion addresses**

Charforge generates random .onion-format addresses. Generated addresses are not verified, and there is no guarantee that they belong to an existing onion service. Use Tor Browser and exercise caution when visiting unknown services.

A random `.onion` address is not a confirmed working service, does not prove ownership, and may never resolve. Charforge does not contact Tor, verify addresses, or access the dark web.

**Magnet URIs**

Charforge generates synthetic BitTorrent magnet URIs using randomly generated infohashes. These identifiers are not associated with verified torrent content and may not resolve to any actual torrent. Charforge does not download or retrieve content.

A generated magnet URI is not a promise that content exists, is available, or is legal. Charforge does not connect to trackers, peers, or any network service and does not open or download torrents.

Users are responsible for how they use any generated identifier and for complying with the laws and policies of their jurisdiction and network.

## Notes and limitations

- Generated onion addresses and magnet infohashes are random identifiers, not verified resources.
- Charforge does not download content, connect to trackers, validate destinations, or automatically open links.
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
└── requirements.txt
```