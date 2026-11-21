# CodeDrop

Paste a code on one computer, copy it on another. A single static page hosted on GitHub Pages.

- Text is encrypted in the browser (PBKDF2 + AES-GCM) with your password before it leaves the device.
- The encrypted blob is stored in a secret gist on your own GitHub account (`codedrop.json`).
- Each device needs a one-time setup: a fine-grained GitHub token with **Gists: read and write**, plus the password.
- No secrets live in this repo.

Version: v1.0.0
