# CodeDrop

Each password opens its own text box. Type a password to open its box on any computer, or click New password to make another. One master password can see and delete every box.

- `index.html` is the whole site, hosted on GitHub Pages.
- Text is encrypted in the browser (PBKDF2 + AES-GCM) with your password before it leaves the device.
- `server/` is a tiny storage server (Python standard library, no dependencies) that keeps one encrypted blob per password (capped at 50). It never sees the password or the plain text.
- The server sits behind a Cloudflare tunnel. Tunnel credentials are not in this repo.

## Server

Files live in `/opt/codedrop`, data in `/var/lib/codedrop`, services are `codedrop` and `codedrop-tunnel`.

- Forgot a password: its box cannot be opened. Remove everything with `sudo rm /var/lib/codedrop/drops/*`.
- Forgot the master password: `sudo rm /var/lib/codedrop/master.json`, then set a new one from the page. Boxes reappear in the master view after each is opened once.
- Remove it entirely: `sudo systemctl disable --now codedrop codedrop-tunnel`.

Version: v5.0.0
