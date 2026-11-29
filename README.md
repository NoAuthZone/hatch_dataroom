<p align="center">
  <img src="img/hatch_dataroom-logo.svg" alt="hatch_dataroom logo" width="140">
</p>

<h1 align="center">hatch<b>_</b>dataroom</h1>

<p align="center">
  Encrypted file exchange between two computers over HTTPS. One Python file, no SMB, no cloud.<br>
  Runs on macOS, Windows and Linux.
</p>

<p align="center">
  <a href="README.de.md">Deutsch</a> · English
</p>

---

## Why

Moving a few files between a Mac and a Windows PC (for example when you set up machines from scratch) usually means SMB shares, USB sticks or a cloud service. `hatch_dataroom` starts a small HTTPS server on one machine; the other machine opens it in a browser or with `curl`. Everything is protected by one password, the connection is encrypted, and the server stops by itself when it is no longer needed.

## Features

- **Single file, standard library only.** No `pip install` needed to run it.
- **HTTPS with TLS 1.3 only** (self-signed certificate is created on first start; the SHA-256 fingerprint is printed so you can compare it with the browser warning).
- **Password login** (random password generated at start, or your own via `TRANSFER_PASSWORD` / `--prompt`).
- **QR code sign-in for phones:** scan the code in the terminal and you are logged in, no typing. The code carries a one-time token that is valid for 30 minutes.
- **Browser UI:** upload (drag and drop, files or folders), download, rename, delete, new folder, SHA-256 per file.
- **ZIP downloads**, plain or **AES-256 encrypted** (open with 7-Zip, Keka or WinZip).
- **`curl` friendly:** upload, download and checksum from scripts.
- **Safe defaults:** local network only, brute-force lockout, rate and connection limits, blocked executable upload types, audit log, automatic stop after 30 minutes of inactivity.

## Screenshots

| Login | QR code in the terminal |
|:--:|:--:|
| <img src="img/login.png" alt="Login page" width="380"> | <img src="img/qr-terminal.png" alt="Terminal with QR code" width="380"> |

| File list | Encrypted ZIP dialog |
|:--:|:--:|
| <img src="img/listing.png" alt="File list" width="380"> | <img src="img/encrypted-zip-dialog.png" alt="Encrypted ZIP dialog" width="380"> |

## Quick start

```bash
git clone https://github.com/NoAuthZone/hatch_dataroom.git
cd hatch_dataroom
python3 hatch_dataroom.py
```

On Windows use `py hatch_dataroom.py` or `python hatch_dataroom.py`.

At startup the script prints the address, the password, the certificate fingerprint and a QR code:

```
Address:  https://192.168.1.20:9001/
Password: ********************
SHA-256:  AB:CD:...
```

1. On the other machine open the address in a browser.
2. Compare the certificate fingerprint with the one shown in the browser warning, then continue.
3. Enter the password (or scan the QR code with a phone).

Files you upload land in a new folder `hatch-YYYYMMDD-HHMMSS` next to the script (it is removed again if it stays empty). Use `--dir FOLDER` to choose another one.

## QR code sign-in

The QR code in the terminal contains the server address and a **one-time token** in the URL fragment (`https://IP:9001/#t=...`):

- valid for **30 minutes** and usable **once**
- the fragment is never sent to the server in a request line, so it does not end up in logs; the login page removes it from the address bar immediately
- a wrong, expired or already used token counts like a wrong password (lockout applies)
- the normal password login keeps working; `--no-qr` turns the code off (and no token is created)

The phone must be in the same network as the computer. On first contact it shows a certificate warning because the certificate is self-signed; confirm it once.

## Encrypted ZIP

In the browser use **Selected as encrypted ZIP** or **This folder as encrypted ZIP**. A dialog suggests a random 20-character password (or type your own, 8 to 128 characters). The password is not stored and is sent in a POST body, never in a URL.

- Format: **WinZip AES-256 (AE-2)**, deflate-compressed, authenticated with HMAC-SHA1
- File names and the folder structure stay readable, only the contents are encrypted
- Windows Explorer and the macOS Archive Utility cannot open AES ZIPs, use [7-Zip](https://www.7-zip.org/) or [Keka](https://www.keka.io/)

AES is not part of the Python standard library, so the script picks the fastest available backend automatically (the ZIP is identical in all cases):

| Backend | Speed | Condition |
|---|---|---|
| `cryptography` package | very fast | installed (optional) |
| OpenSSL used by Python itself (via `ctypes`) | very fast | found and passes a self-test |
| Built-in pure Python AES | about 1 MB/s | always available |

The active backend is shown at startup (`encrypted ZIP: AES via ...`).

With `curl`:

```bash
curl --cacert cert.pem -u :PW \
     --data-urlencode password=ZIPPASSWORD -d path=/ -d zip=a.txt -d zip=sub \
     https://IP:9001/__zip -o files.zip
```

Leave out `zip=` to pack the whole folder.

## Using curl

There is no user name; leave it empty (`-u :PW`).

```bash
# upload
curl --cacert cert.pem -u :PW -T file.zip https://IP:9001/file.zip
# download
curl --cacert cert.pem -u :PW -O https://IP:9001/file.zip
# checksum
curl --cacert cert.pem -u :PW "https://IP:9001/file.zip?sha256"
```

`cert.pem` is created next to the script on first start; copy it to the other machine or compare the fingerprint.

## Options

| Option | Meaning |
|---|---|
| `--dir FOLDER` | Data room folder (default: new `hatch-YYYYMMDD-HHMMSS` next to the script) |
| `--port PORT` | Default `9001` |
| `--bind ADDRESS` | Default `0.0.0.0` |
| `--allow NET` | Accept only this IP/subnet, e.g. `192.168.1.0/24` (repeatable). Default: local network only. `--allow any` accepts every address |
| `--no-ask` | Do not ask for the client IP at startup |
| `--tls12` | Also allow TLS 1.2 (default: TLS 1.3 only) |
| `--on-conflict MODE` | Upload to an existing name: `rename` (default), `fail` (HTTP 409) or `overwrite` |
| `--idle-minutes N` | Stop after N minutes without activity (default 30, `0` = off) |
| `--once` | Stop after the first completed transfer |
| `--read-only` | Downloads only |
| `--block-ext LIST` | Refuse these upload types (default: executables, scripts, installers, macro documents, link files; `none` = off) |
| `--max-conn N` | Open connections per client address (default 20, `0` = off) |
| `--rate N` | Requests per second per client address (default 30, `0` = off) |
| `--prompt` | Ask for the password instead of generating one |
| `--max-mb N` | Maximum upload size in MB (default 2048) |
| `--session-hours N` | Browser session lifetime (default 8) |
| `--log FILE` / `--no-log` | Audit log (default `./hatch.log`) |
| `--no-qr` | Do not print the QR code |
| `--new-cert` | Regenerate the certificate (for example after an IP change) |

The password can also be set with the environment variable `TRANSFER_PASSWORD`.

## Security notes

- Meant for a trusted local network and short sessions, not for the open internet.
- Five wrong passwords lock the client address for 60 seconds; repeated lockouts double the time up to one hour.
- Hidden files (names starting with `.`) and the script's own files are neither listed nor reachable.
- Session cookie is `HttpOnly`, `Secure`, `SameSite=Strict`; downloads are served with a sandboxed, script-less content security policy.
- Every login, upload, download and ZIP is written to the audit log.
- A self-signed certificate protects against eavesdropping, but only if you check the fingerprint on first contact.

## Requirements

- Python 3.8 or newer (developed and tested with Python 3.13)
- To create the certificate: the `openssl` command-line tool **or** `pip install cryptography`
- A way to open AES ZIPs (7-Zip, Keka, WinZip) if you use encrypted ZIP downloads

## Project

Repository: <https://github.com/NoAuthZone/hatch_dataroom/>
