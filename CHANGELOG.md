# Changelog

Notable changes to CodeDrop. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow [semantic versioning](https://semver.org).

Boxes saved by any earlier version open in every later version.

## [5.2.0] - 2026-12-25

Getting CodeDrop ready for other people to use and contribute to. No change to how boxes are encrypted or stored, and the storage server is unchanged.

### Added

- A short introduction on the first screen: what CodeDrop is, the three steps to use it, and what to know before relying on it. The steps fold away once you have opened a box on that device.
- "Show what I type" on the password screen, to catch typos.
- A plain warning, shown when making a new box, if the CodeDrop you are using has a master password and its owner can therefore read your box.
- A reminder inside each box of the address to open on your other device, with a button to copy it.
- Clear messages when the storage server cannot be reached, when the browser is too old, and when a copy has not been given a server address.
- A footer with the version and a link to how it works.
- `config.js`, so people hosting their own copy set the storage server address in one obvious place.
- Automated tests for encrypting and decrypting, wrong passwords, the storage server, and the whole page working against the server, run on every push and pull request with GitHub Actions.
- Boxes saved by v5.1.0 kept as test fixtures, so a future change that would lock people out fails the tests.
- MIT licence, a full README, CONTRIBUTING, SECURITY, and issue and pull request templates.
- An example Cloudflare Tunnel file and documented settings in the systemd service file.

### Changed

- The encryption code moved out of `index.html` into `js/crypto.js`, unchanged, so the tests run the same code the page does.
- Friendlier wording for an unknown password and for a password that is already in use.
- Status messages are announced to screen readers.

### Removed

- Unused styles left over from v3.

## [5.1.0] - 2026-12-08

### Added

- Change a box's password, from inside the box or from the master view.
- Separate "Show password" and "Show text" buttons for each box in the master view.

### Changed

- Boxes last saved before the master password was set are labelled as locked in the master view, with an explanation of how to make them readable.

## [5.0.0] - 2026-12-04

### Added

- A master password that can list every box, read its password and text, and delete one or all of them. Each save also stores a copy of the box encrypted to the master's public key.

## [4.0.0] - 2026-12-04

### Changed

- Each password now opens its own box. Typing a different password on the first screen opens a different box, and "New password" makes another one. This replaced the single box of v2 and the list of v3.
- The storage server keeps one encrypted file per password, up to 50, and carries the earlier single box over.

### Added

- Delete a box, with a second click to confirm.

## [3.0.0] - 2026-12-04

### Changed

- One password opened a list of named entries instead of a single text. Replaced by separate boxes in 4.0.0; boxes from this version are shown as plain lines.

## [2.0.0] - 2026-11-21

### Changed

- Storage moved from a private GitHub gist to a small storage server, so a device needs only the password and no GitHub token.

## [1.0.0] - 2026-11-21

### Added

- First version: one page that encrypts a piece of text in the browser and stores it in a private GitHub gist.

[5.2.0]: https://github.com/Brandonshev/codedrop/releases/tag/v5.2.0
