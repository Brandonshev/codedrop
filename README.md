# CodeDrop

Keep a piece of text behind a password, then copy it on any other device.

Open the page on your Mac, make a box with a password, and paste a code into it. Open the same page on your Windows PC or your phone, type the same password, and the code is there to copy. No account, no email, no app to install.

[![Tests](https://github.com/Brandonshev/codedrop/actions/workflows/tests.yml/badge.svg)](https://github.com/Brandonshev/codedrop/actions/workflows/tests.yml)

## What it does

- **Each password opens its own box.** A box holds one piece of text. Type a different password and you get a different box.
- **Your text is encrypted in your browser** before it is sent anywhere. The storage server only ever holds scrambled data.
- **Works between any devices with a modern browser.** Nothing is installed.
- **One optional master password** lets the person who runs a CodeDrop see and delete every box on it (see [the master password](#the-master-password)).
- **Small on purpose.** One web page, one script, and one Python file with no dependencies.

## Who it's for

CodeDrop is for moving short bits of text between your own devices, or between you and someone you can tell a password to: a login code, a Wi-Fi password, a link, a snippet of config.

It is **not** a password manager, a backup, or a place to keep anything you cannot afford to lose or to have read. For that, use a proper password manager. Read [the honest limits](#security-the-honest-limits) before you put anything sensitive in a box.

## How to use it

1. Open the CodeDrop page.
2. **First time:** click **New password**, choose a password of 8 or more characters, and type it twice. That makes your box.
3. Type or paste your text and click **Save**.
4. On your other device, open the same page, type the same password and click **Unlock**. Click **Copy**.

Inside a box you can also change its password, delete it, or lock the page again.

Things to know before you rely on it:

- There is no "forgot password". A lost password cannot be reset. The only exception is a CodeDrop with a master password, whose owner can look it up for you.
- Anyone who types the same password opens the same box, so choose one nobody would guess.
- A box holds one text. Saving replaces what was there. There is no history.

### Where to find a CodeDrop page

CodeDrop is something you host yourself (it takes one static page and one small server, see [Self-hosting](#self-hosting)).

The author runs a personal copy at <https://brandonshev.github.io/codedrop/>. It is not a public service: it has a master password, so the author can read every box saved there, it holds 50 boxes at most, and it can be changed or wiped at any time. Use it to see how CodeDrop works, not to store anything.

## How the encryption works

All of it happens in your browser, in [`js/crypto.js`](js/crypto.js), using the Web Crypto API that browsers ship with. There are no libraries.

When you save a box:

1. The page makes 16 random bytes of salt and stretches your password into a 256-bit key with **PBKDF2-HMAC-SHA256, 600,000 rounds**.
2. It encrypts your text with **AES-256-GCM** using a fresh random 12-byte nonce. GCM also detects tampering, so a wrong password or altered data fails to open instead of producing rubbish.
3. It sends the result, `{ v, salt, iv, ct, at }`, to the storage server. `at` is the time of the save and is not encrypted.

To find your box without telling the server your password, the page also turns the password into a separate **lookup key**: PBKDF2-HMAC-SHA256 with the same 600,000 rounds and a fixed salt. That lookup key is sent to the server with each request. The server stores only a SHA-256 hash of it, as the box's file name.

| | Leaves your device? | Stored on the server? |
|---|---|---|
| Your password | No | No |
| Your text | No | No |
| The encryption key | No | No |
| The lookup key | Yes, over HTTPS | Only as a SHA-256 hash |
| The encrypted box | Yes, over HTTPS | Yes |
| Time of last save, size of the box, your IP address | Yes | Time and size are stored. The storage server keeps no request log, but whatever provides HTTPS in front of it may. |

### The master password

Whoever runs a CodeDrop can set one master password. Doing so creates an RSA-OAEP 2048-bit key pair in their browser. The public half is stored on the server in the clear. The private half is stored encrypted with the master password, exactly like a box.

From then on, every time a box is saved (or opened, if it has no copy yet), the page also encrypts a copy of **that box's password and text** to the master's public key and stores it beside the box. Only the master password can unlock the private key that reads those copies. The master view lists every box, shows its password and text, and can change its password or delete it.

A box that has not been opened or saved since the master was set has no copy, so the master can see that it exists and delete it, but cannot read it.

The page tells people making a new box when the CodeDrop they are using has a master.

## Security: the honest limits

CodeDrop has not been audited. It was built as a personal tool. These are the limits known today:

- **The password is the only thing protecting a box.** There are no usernames, so anyone who guesses any password in use opens that box. Short or common passwords are guessable.
- **Whoever runs the server can try to guess passwords offline.** They hold the encrypted boxes and the hashed lookup keys, and can test guesses against them as fast as their hardware allows. 600,000 rounds of PBKDF2 slows this down. It does not save a weak password.
- **The lookup key uses a fixed salt**, the same for every CodeDrop. That is what makes "same password, same box" work, and it means an attacker can prepare guesses in advance and reuse them against any CodeDrop server's data.
- **If there is a master password, the person who set it can read your box**, including the password you chose for it. Do not reuse a password from anywhere else.
- **On a new server, the first person to set a master password gets it.** If you host your own, set it straight away.
- **You have to trust whoever serves the page.** The page is the code that handles your password. Whoever hosts it, or anyone who compromises that host, could serve a version that sends your password somewhere. This is true of every web app that encrypts in the browser.
- **Guess limiting is basic.** The server allows 10 wrong passwords per visitor address every 5 minutes, and trusts the `CF-Connecting-IP` header to know the address. Behind Cloudflare that header is reliable. Behind anything else you must set it yourself (see below), or the limit can be bypassed.
- **Anyone can make boxes.** A server holds 50 boxes and allows 10 new ones per visitor per hour. Someone could fill it up so nobody else can make a box. Existing boxes keep working when it is full.
- **Anyone with a box's password can delete it or change its password.**
- **No recovery, no backups, no history.** Without a master, a forgotten password means a lost box. Two devices saving at once means the last save wins.
- **The page does not lock itself.** While a box is open, its text is on screen and its password is in the page's memory until you click Lock or close the tab. Copied text stays in your clipboard.
- **The time of the last save is visible to the server**, along with the size of each box and the address of whoever connects.

If you find a problem that is not on this list, see [SECURITY.md](SECURITY.md).

## Self-hosting

You need two things: somewhere to serve three static files, and a machine that can run one Python file behind HTTPS.

### 1. The page

The page is `index.html`, `config.js` and `js/crypto.js`. Any static host works.

**With GitHub Pages:**

1. Fork this repository.
2. In your fork, open **Settings → Pages** and publish from the `main` branch, root folder.
3. Edit `config.js` and set `window.CODEDROP_API` to the HTTPS address of your storage server (next step), with no trailing slash.

Your page will be at `https://YOUR-NAME.github.io/codedrop/`.

The page must be served over HTTPS (or from `localhost` while developing). Browsers switch the Web Crypto API off on plain HTTP.

### 2. The storage server

`server/server.py` needs Python 3.11 or newer and nothing else. It listens on `127.0.0.1` only, so it must sit behind something that provides HTTPS.

On a Linux machine with systemd:

```bash
# A user with no login and no home folder to run it
sudo useradd --system --no-create-home --shell /usr/sbin/nologin codedrop

sudo install -d -o root -g codedrop -m 750 /opt/codedrop
sudo install -o root -g codedrop -m 640 server/server.py /opt/codedrop/
sudo install -m 644 server/codedrop.service /etc/systemd/system/
```

Open `/etc/systemd/system/codedrop.service` and set `CODEDROP_ORIGIN` to the address your page is served from. Use the scheme and host only: for a GitHub Pages site that is `https://YOUR-NAME.github.io`, with no `/codedrop` and no trailing slash. Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now codedrop
curl http://127.0.0.1:8377/health      # {"ok": true, "version": "...", "master": false}
```

Settings, all optional environment variables:

| Variable | Default | What it is |
|---|---|---|
| `CODEDROP_ORIGIN` | `https://brandonshev.github.io` | The only page browsers will allow to talk to this server. Set it to yours. |
| `CODEDROP_PORT` | `8377` | Port to listen on, on `127.0.0.1`. |
| `STATE_DIRECTORY` | `/var/lib/codedrop` | Where boxes are kept. systemd sets this for you. |

The service file caps the server at 48 MB of memory and 20% of one CPU. In practice it uses far less.

### 3. HTTPS in front of the server

**Cloudflare Tunnel** (no open ports, and Cloudflare supplies the visitor address the guess limit relies on): copy `server/tunnel.example.yml`, follow the comments in it, and install `server/codedrop-tunnel.service`.

**Caddy** (or any reverse proxy): forward to the server and set the visitor address header yourself, so it cannot be faked:

```
drop.example.com {
    reverse_proxy 127.0.0.1:8377 {
        header_up CF-Connecting-IP {remote_host}
    }
}
```

### 4. Check it, then set the master password

1. Open your page. If it says it cannot reach the storage server, check `config.js`, `CODEDROP_ORIGIN`, and that `https://YOUR-SERVER/health` answers.
2. Click **New password**, tick **Make this the master password**, and create it. Do this before you share the address: the first person to do it becomes the master, and the option then disappears. If you do not want a master at all, be aware that the option stays available to every visitor until someone uses it.

### Looking after it

- **Back up** `/var/lib/codedrop`. It holds one small file per box plus `master.json`.
- **Upgrade** by replacing `/opt/codedrop/server.py` and the three page files, then `sudo systemctl restart codedrop`. Stored boxes are never rewritten by an upgrade.
- **Forgot a box password:** if the box shows its password in the master view, read it there or set a new one. If it shows as locked, it cannot be opened, only deleted.
- **Forgot the master password:** `sudo rm /var/lib/codedrop/master.json`, then set a new one from the page. Boxes reappear in the master view after each has been opened once with its own password.
- **Start again from nothing:** `sudo rm /var/lib/codedrop/drops/* /var/lib/codedrop/master.json`.
- **Remove it:** `sudo systemctl disable --now codedrop codedrop-tunnel`.

## Developing and testing

```bash
npm run test:unit      # encryption and project checks. Needs only Node 22+
npm run test:server    # the storage server. Needs only Python 3.11+
npm install            # once, to get the simulated browser used below
npm run test:e2e       # the real page driving the real server
npm test               # all three
```

To run it by hand, start the server and a static file server in two terminals, and point a local, uncommitted edit of `config.js` at `http://127.0.0.1:8377`:

```bash
CODEDROP_ORIGIN=http://localhost:8000 STATE_DIRECTORY=./data python3 server/server.py
python3 -m http.server 8000        # then open http://localhost:8000
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose a change.

### What is in this repository

| Path | What it is |
|---|---|
| `index.html` | The page: layout, wording and behaviour |
| `js/crypto.js` | Everything that touches a password or plain text |
| `config.js` | The storage server address for this copy |
| `server/server.py` | The storage server |
| `server/*.service`, `server/tunnel.example.yml` | Examples for running the server with systemd and Cloudflare Tunnel |
| `tests/` | Encryption, storage server and end-to-end tests, plus boxes saved by old versions |
| `workflow.json` | A manifest used by the author's own tooling. CodeDrop does not read it. |

The page shows its version in the top-right corner. The storage server reports its own version at `/health`; that number only changes when the server itself changes.

## Licence

[MIT](LICENSE). Copyright 2026 Brandon Shevelev.

The page and the server use no third-party code. The test suite uses [jsdom](https://github.com/jsdom/jsdom) (MIT) as a development-only dependency; it is not part of what you deploy.
