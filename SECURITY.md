# Security

CodeDrop handles passwords and private text, so security reports are taken seriously. It is also a small hobby project maintained by one person, has not been professionally audited, and comes with no warranty. Please read the [honest limits in the README](README.md#security-the-honest-limits) before relying on it.

## Supported versions

Only the latest release is supported. Fixes are not back-ported.

## Reporting a problem

**Please do not open a public issue for a security problem.**

Report it privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability** ([direct link](https://github.com/Brandonshev/codedrop/security/advisories/new)). Only the maintainer can see the report.

Please include:

- what the problem is and what an attacker could do with it
- the steps to reproduce it, or a proof of concept
- the version shown in the corner of the page, and whether it affects the page, the server, or both

Do not include real passwords or the contents of anyone's boxes. Test against a copy you host yourself, not against someone else's CodeDrop.

This is a spare-time project, so there is no guaranteed response time and no bug bounty. You will get a reply as soon as the maintainer can manage, and credit in the changelog if you would like it.

## What counts

Reports that are especially useful:

- reading, changing or deleting a box without its password or the master password
- recovering a password or plain text from what the server stores or receives
- getting the page to run someone else's script, or to send a password or text anywhere other than the storage server in `config.js`
- bypassing the server's limits in a way the README does not already describe
- the storage server writing or deleting files outside its data folder

## Already known

These are design limits, not new findings. They are described in the README:

- weak passwords can be guessed, online or offline by whoever holds the server's data
- the lookup key uses a fixed salt
- a master password, if one is set, can read every box
- the first visitor to a new server can claim the master password
- whoever serves the page must be trusted
- the guess limit depends on the visitor address header set by the proxy in front of the server
- anyone can create boxes until the server is full

Suggestions for improving any of these are welcome as ordinary issues.

## If you host a CodeDrop

- Set your master password as soon as the server is up.
- Keep `CODEDROP_ORIGIN` set to your own page's address.
- Never commit tunnel credentials, `master.json` or anything from the data folder. `.gitignore` covers the usual names.
