# CodeDrop

Keep a short list of passwords and codes, and copy them on any computer. Open the page, type the password, done.

- `index.html` is the whole site, hosted on GitHub Pages.
- Text is encrypted in the browser (PBKDF2 + AES-GCM) with your password before it leaves the device.
- `server/` is a tiny storage server (Python standard library, no dependencies) that keeps the one encrypted blob. It never sees the password or the plain text.
- The server sits behind a Cloudflare tunnel. Tunnel credentials are not in this repo.

## Server

Files live in `/opt/codedrop`, data in `/var/lib/codedrop`, services are `codedrop` and `codedrop-tunnel`.

- Forgot the password: `sudo rm /var/lib/codedrop/*` then open the page and set a new one.
- Remove it entirely: `sudo systemctl disable --now codedrop codedrop-tunnel`.

Version: v3.0.0
