# Security

## Reporting a problem

Please don't open a public issue for a security hole. Use **Security > Report a
vulnerability** on this repository (private), and you'll get an answer there.

## How Guardian is protected

**The pairing code is the root of trust.** It is created on the child's PC at
install, shown once to the admin, and kept in `C:\ProgramData\Guardian\agent.json`,
which only SYSTEM and administrators can read. It is never sent anywhere.

**Everything between a parent app and the child's PC is end-to-end encrypted**
(`agent/src/e2e.rs`, `relay/web/e2e.js`):

- Both sides stretch the pairing code into a key (PBKDF2-HMAC-SHA256, 600,000
  rounds, salted with the device ID), so recorded traffic can't be used to guess
  the code offline in any practical time.
- Each connection makes fresh P-256 keys (ECDH). Session keys come from HKDF over
  the ECDH secret and the stretched code, tied to a hash of the whole handshake.
  Both sides prove they hold the keys before anything else is said, so a fake
  relay, a fake "PC" or a fake parent app without the code gets nowhere.
- After that every message, in both directions, is AES-256-GCM with a counter that
  only goes up: the screen, clipboard, files, rules, approvals, mouse and keyboard.
  Messages can't be read, changed, replayed or re-ordered. One bad message closes
  the channel.
- Fresh keys per connection mean old recordings stay unreadable even if the
  pairing code leaks later (forward secrecy).
- The child's PC accepts **no** orders in the clear. Parent apps accept nothing in
  the clear once a channel is open, and refuse to fall back to the old unencrypted
  sign-in for a PC that has ever used encryption.

**The relay is not trusted.** It sees who is connected and how much they send,
never what. In Home mode it runs on the parent's PC; in Relay mode it can run on
any server without that server being able to watch or control anything.

**Each parent app has its own device key** (ECDSA P-256, created in the app and
not exportable). The child's PC remembers the public half, so knowing the pairing
code and a parent's ID is not enough to act as that parent. A new app still has
to be approved by a parent who is already in.

**Wrong codes are rate limited**: five in a row lock sign-in for five minutes.

**On the child's PC** the agent runs as a protected SYSTEM service; a standard
user can't stop it, read its settings or change its program folder.

**Builds and updates.** Both PCs update themselves from this repository's GitHub
releases over HTTPS. The release workflow pins every action to an exact commit,
dependencies are checked daily against the vulnerability databases, and the
`main` branch can't be force-pushed or deleted.

## What this does not protect against

- **Someone with the pairing code and an approved parent app** has full control.
  That is the point of the app; keep the code and the parents' PCs safe.
- **An administrator on the child's PC** can read the pairing code or remove Guardian.
- **A compromised GitHub account or release** would be installed by the updaters.
  Releases are not yet signed with a separate key; protect the account with
  two-factor authentication. (Signing updates is the next step worth taking.)
- **The relay can cut the connection** or delay it. Restrictions on the child's PC
  stay on when that happens; they are enforced there, not by the relay.
- **Home mode uses plain `ws://` on the home network.** The contents are encrypted
  end to end as above, but someone on the same network can see that Guardian is in
  use and when.
- **Browser VPN or proxy extensions** can get around the website filter (see SETUP.md).
