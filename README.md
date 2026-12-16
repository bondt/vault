# VAULT

A single-file PHP app for keeping a piece of secret text and a few files behind a key. There are no accounts: open the page, type, save, and copy the key it gives you. Anyone with that key can open the vault again; nobody without it can.

- One PHP file plus SQLite. No framework, no build step, no JavaScript dependencies.
- Text, file names and file contents are encrypted with AES-256-GCM.
- Built-in limits against key guessing, spam and storage abuse, all set in one config file.
- Self-hosted fonts and a strict Content Security Policy: the page makes no third-party requests.

## Requirements

- PHP 8.0 or newer with the `pdo_sqlite` and `openssl` extensions
- **Apache** with `.htaccess` support (`AllowOverride` must allow `FilesMatch` and `Require`). For other servers, see [Other web servers](#other-web-servers).
- A folder the web server can write to: the database, secret, log and sessions are created next to `index.php`.

## Install

1. Copy `index.php`, `vault-config.php`, `.user.ini`, `manifest.webmanifest`, `sw.js` and the `fonts/` and `icons/` folders into a folder on your web server.
2. Open the page in a browser. On the first request it creates:
   - `.htaccess`, which blocks web access to the files below
   - `.ht_vault.sqlite`, the database
   - `.ht_vault.secret`, the server secret
   - `.ht_vault_sessions/`, the PHP sessions for this page
3. Check that the data really is blocked: opening `https://your-site/path/.ht_vault.sqlite` and `https://your-site/path/vault-config.php` must **not** return the file.
4. Use HTTPS. The session cookies are marked `Secure` only when the page is served over HTTPS.

`.user.ini` raises PHP's upload limits to match the default file limits. It applies on PHP-FPM/CGI setups. With `mod_php`, set `upload_max_filesize`, `post_max_size` and `max_file_uploads` in your PHP or Apache configuration instead.

## Configure

Edit `vault-config.php`. Every setting is commented. The main groups:

| Group | What it controls |
|---|---|
| Guessing keys | Failed attempts per IP and in total, lockout times, delay per failure |
| Writing | Saves and new vaults per IP |
| Sizes | Minimum and maximum key length, maximum text size |
| Storage | Maximum number of vaults, database size, and deletion of unused vaults |
| Files | Uploads per vault, total file size per vault, and how often an open page checks for files added or deleted on other devices |
| Traffic | File upload and download volume per vault before it is paused |
| Session & log | Idle lock time and log size |
| Header image | Your own logo in the header, or none (the default is a vault icon with a blindfold) |

To brand the page, put your logo next to `index.php` and set `'header_image' => 'logo.svg'` and `'header_image_alt' => 'Your Business'`. The image is scaled to the height of the title and tagline. It must be on the same site: the Content Security Policy blocks images from other sites.

Set a `_max` value to `0` to switch that limit off. Every time a limit is hit, a line is written to `.ht_vault.log`.

Consider raising `min_key_length` if your users will choose their own keys: short keys are far easier to guess than the 20-character keys the page generates.

## Install as an app

VAULT is a Progressive Web App. On a phone, use **Add to Home Screen** (iOS Safari) or **Install app** (Android Chrome), and it opens full-screen like a native app. Installing needs HTTPS.

The service worker (`sw.js`) caches only the fonts and icons. The page, vault text and files are never cached or stored on the device: without a connection, the app shows an offline notice instead.

To rebrand the app, replace the images in `icons/` (keep the file names and sizes) and change `name` and `short_name` in `manifest.webmanifest`. If you change any cached file, bump `VERSION` in `sw.js` so installed apps pick up the change.

## Back up

Back up `.ht_vault.sqlite` **and** `.ht_vault.secret` together. Without the secret, the vaults in the database cannot be decrypted, and nothing can recover them.

## How it works

- **The key is everything.** A vault's database row is found by an HMAC of the key, and its encryption key is derived from the key with PBKDF2 (100,000 rounds). Both mix in the server secret. The key itself is never stored.
- **Generated keys** are 20 characters from a 32-character alphabet (about 100 bits), shown as `XXXXX-XXXXX-XXXXX-XXXXX`. When opening, they are also accepted in lowercase and without dashes.
- **Files** are encrypted with the same key as the text, names included, and stored inside the database.
- **Changing the key** (a new random key, or one you choose) re-encrypts the text and files, and the old key stops working.
- **Burning** a vault deletes its text and files. SQLite's `secure_delete` overwrites the deleted data.
- **Sessions** are kept in `.ht_vault_sessions/`, not in the server's shared temp folder. The vault key and the derived encryption key are sealed in the session with a random key that only the visitor's browser holds (the `vault_k` cookie). The vault text is never stored in the session. A session locks after 30 minutes of inactivity (configurable).
- **Requests** are checked with a CSRF token and `Sec-Fetch-Site`/`Origin`. Cookies are `HttpOnly` and `SameSite=Strict`.
- **IP addresses** are stored only as keyed hashes, used for the rate limits. IPv6 addresses are counted per /64.

## What it protects against, and what it doesn't

**Protected:**
- Someone who gets a copy of the database alone. Without the server secret it can't be decrypted or brute-forced.
- Someone who can read the session files alone. They don't contain the vault key or text in readable form.
- Guessing keys through the page. The guessing limits make generated keys practically impossible to find.

**Not protected:**
- **Anyone who has the key.** There is no second factor.
- **Weak custom keys against someone who has both the database and the server secret.** They can guess offline, with no rate limit.
- **Whoever runs the server.** Keys reach PHP in plain text when they are used, so someone who can change the code can log them.
- **A browser left with a vault open.** Until the idle lock kicks in, anyone using that browser can read the vault.

This is a small self-hosted tool, not an audited product. Don't use it for secrets whose loss would be serious.

## Other web servers

Without Apache, the generated `.htaccess` does nothing, and **your database, server secret, log, sessions and config may be downloadable**. Block them yourself. For nginx:

```nginx
location ~ (^|/)\.ht                   { deny all; }
location ~ (^|/)\.user\.ini$           { deny all; }
location ~ (^|/)vault-config\.php$     { deny all; }
location ~ \.(sqlite|sqlite3|db|log|secret|bak)$ { deny all; }
```

Place these before your PHP `location` block, then check step 3 of [Install](#install).

## Upgrading from earlier versions

- Vaults saved before the server secret was introduced (v1) are re-encrypted with the secret the first time they are opened. Until then, they can be decrypted from the database alone.
- Sessions moved to `.ht_vault_sessions/`, so anyone who has the page open is asked for their key again after the upgrade.

## Credits

This project was co-written with [Claude](https://claude.ai), an AI assistant made by Anthropic. Claude helped with the code, the security hardening and this README.

## License

The code is MIT licensed: see [LICENSE](LICENSE).

The fonts in `fonts/` (Space Grotesk and JetBrains Mono) are under the SIL Open Font License 1.1: see `fonts/OFL-SpaceGrotesk.txt` and `fonts/OFL-JetBrainsMono.txt`.
