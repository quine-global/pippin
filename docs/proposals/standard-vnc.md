# Proposal: Standard VNC Connections

**Status:** Implemented on the `add-vnc-classic` branch; not yet tried against a real server

## Summary

Let `pippin` connect to ordinary VNC servers that ask only for a password, as Apple's Screen Sharing app does with its "Standard" type. High Performance connections to a Mac stay as they are, and the UI layout doesn't change.

## Problem

A Linux VM running a VNC server on port 5901 opens in Screen Sharing with the username left blank. In `pippin` 0.2.1 it can't be used:

* **The dialog blocks it:** Connect stays disabled until User is filled in.
* **The login isn't supported:** The server offers only RFB security type 2 (VNC password). `pippin` accepts only type 33 (Apple).
* **The picture isn't supported:** `pippin` shows HEVC video sent over UDP. A VNC server sends screen updates over TCP, in encodings `pippin` can't decode.

Enabling Connect alone would only move the failure to just after connecting.

## Proposed Behavior

| Area | Behavior |
|---|---|
| Choosing the mode | A blank username means standard VNC. With a username, `pippin` uses Apple's login only. |
| Dialog | Connect works with User blank, once there is a password. Same fields and layout. |
| Port | Host accepts `host:port`, e.g. `vm.local:5901`. `--port` still works; giving two different ports is an error. |
| Command line | `pippin vm.local:5901` works without `--user` and prompts for the password. |
| Remembering | Host, port and password can be remembered with a blank username. |
| Picture | Scaled to fit the window. The server keeps its own resolution, and changes it makes are followed. |
| Input | Keyboard, mouse and scrolling, with one wheel click per notch. |
| Clipboard | Plain text, both ways. |

On the command line, a remembered username for the same host still applies. `--user ""` forces standard VNC.

### Errors

* **A Mac with no username given:** if it doesn't offer a VNC password login, say that it needs a username.
* **A VNC server with a username given:** say that it takes no username and to leave User blank.
* **Wrong password:** say "Wrong password", without mentioning a username.

## Design

* **Protocol:** A new module handles the RFB 3.3, 3.7 and 3.8 handshakes, security types 1 (none) and 2 (VNC password), and the messages in both directions.
* **Encodings:** ZRLE, CopyRect and Raw, plus the cursor and desktop size pseudo-encodings. Raw is the fallback every server must support.
* **Session:** `src/session/` picks the mode before it opens any UDP ports. Standard sessions use one TCP connection and start no media or audio threads. They emit the same events as today, so reconnecting and generation tagging still work.
* **Rendering:** The renderer gains an RGB picture layout next to its YUV ones.
* **Modifier keys:** `pippin` sends Alt as Meta, which Macs expect. Standard servers get Alt instead, unless the server identifies itself as a Mac.
* **Untrusted input:** Sizes, rectangles and compressed data from the server are checked against limits before memory is allocated or written.
* **Dependency:** The `des` crate, for the VNC password challenge. `Cargo.lock` and the Flatpak's `cargo-sources.json` change with it.

## Security

* **Weak login:** VNC passwords use DES and only their first 8 characters count. Someone who records the login can try to guess the password offline.
* **No encryption:** With security type 2, the screen, keystrokes and clipboard travel in the clear. Use it on a trusted network or through a VPN or SSH tunnel. The README would say so.
* **No fallback:** A connection with a username never falls back to VNC login. Otherwise a fake server could collect a guessable form of a Mac account password.

## Limitations

* No sound.
* The toolbar's **½** button stays visible but does nothing, since the UI isn't changing.
* Resizing the window doesn't resize the server's desktop.
* Clipboard text outside Latin-1, such as emoji, isn't copied correctly.
* Encrypted VNC variants (TLS, VeNCrypt, RA2) aren't supported.

## Testing

* **Unit tests:** the password challenge, each encoding, malformed and oversized data, `host:port` parsing, and the dialog with a blank username.
* **Fake server test:** a full session over loopback: login, first picture, input, clipboard, resize and disconnect.
* **By hand:** the real VM, and a High Performance Mac to check for regressions. Both need someone with access to those machines; automated tests can't cover them.

## Work Order

1. Handshake, password login and error messages.
2. Screen updates and rendering.
3. Input, cursor and clipboard.
4. Dialog, `host:port`, remembered details and README.

These would ship together, since a partial version isn't usable.

## Open Questions

1. Is typing `host:port` into Host good enough, or should the dialog get a Port field after all?
2. Should this go to the upstream project too, or stay in this fork? It widens `pippin` beyond Mac High Performance sessions.
