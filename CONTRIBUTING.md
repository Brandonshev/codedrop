# Contributing to CodeDrop

Thanks for wanting to help. CodeDrop is a small, one-person project, so this guide is short.

## Before you start

- **Bugs:** open an issue using the "Something is broken" form.
- **Ideas:** open an issue first, before writing code. It saves you building something that will not be merged.
- **Security problems:** do not open a public issue. See [SECURITY.md](SECURITY.md).
- Never paste a real password or the contents of a real box into an issue, a pull request or a test.

## What CodeDrop is trying to be

Keep these in mind, because changes that go against them are unlikely to be accepted:

1. **Small.** One page, one crypto file, one server file.
2. **No dependencies at run time.** The page loads nothing from other websites: no libraries, fonts, analytics or CDNs. The server uses only Python's standard library. A test checks the page for this.
3. **Old boxes always open.** The stored format does not change. See the next section.
4. **Usable by someone who is not technical.** Wording on the page should make sense to a person who has never heard of encryption.

## The one hard rule: do not break stored boxes

`js/crypto.js` describes the stored format at the top. Boxes saved by every earlier version must keep opening.

- `tests/fixtures/` holds boxes written by older versions. **Never edit or regenerate those files.** The tests decrypt them with the current code.
- If a change genuinely needs a new format, add it alongside the old one with a new `v` number, keep reading the old one, add a new fixture file, and explain the migration in your pull request.
- Do not change the PBKDF2 round count, the fixed lookup salt, or the field names. Any of those would lock people out of their boxes.

## Getting set up

You need Node 22 or newer and Python 3.11 or newer. Those are the oldest versions the tests run on.

```bash
git clone https://github.com/YOUR-NAME/codedrop
cd codedrop
npm run test:unit      # encryption and project checks, no install needed
npm run test:server    # storage server, no install needed
npm install            # once, for the simulated browser
npm run test:e2e       # the real page against the real server
```

`npm test` runs all three. The same tests run on every pull request through GitHub Actions.

To try the page by hand, see "Developing and testing" in the [README](README.md). When you point `config.js` at a local server, do not commit that edit.

## Where things live

| If you are changing... | Look in... | And run... |
|---|---|---|
| Layout, wording, buttons, behaviour | `index.html` | `npm run test:e2e` |
| Anything involving a password or plain text | `js/crypto.js` | `npm run test:unit` |
| What the server accepts, stores or limits | `server/server.py` | `npm run test:server` |

Add or update a test with every change in behaviour. A bug fix should come with a test that fails without the fix.

## Style

- Plain JavaScript and plain Python, in the style of the code around your change. No build step, no frameworks, no TypeScript.
- Never put text from a box or a password into the page as HTML. Use `textContent`. A test checks for this.
- Comments explain why, in full sentences.
- **Australian spelling** in everything a person reads: docs, comments and the page itself (colour, behaviour, organise, licence as a noun). Identifiers and file names that tools expect, such as CSS `color` or `LICENSE`, stay as they are.
- Do not add user counts, testimonials or claims that have not been measured.

## Versions and the changelog

If people using or hosting CodeDrop would notice your change:

1. Bump `VERSION` in `index.html`, the two `?v=` values on its script tags, and `version` in `package.json`. A test fails if they differ.
2. Add an entry at the top of [CHANGELOG.md](CHANGELOG.md).
3. If `server/server.py` changed, bump its `VERSION` too. The server's number only moves when the server changes.

Use [semantic versioning](https://semver.org): fixes bump the last number, new features the middle one, and anything that needs people to do something when they upgrade bumps the first.

## Pull requests

- Keep each pull request to one change.
- Fill in the template. Say what you tested and how.
- Do not include secrets, your own server address, or data from a real CodeDrop.
- By contributing, you agree that your work is released under the project's [MIT licence](LICENSE).

AI-assisted contributions are welcome. You are responsible for understanding and testing what you submit.
