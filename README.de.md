<p align="center">
  <img src="img/hatch_dataroom.svg" alt="hatch_dataroom Logo" width="140">
</p>

<h1 align="center">hatch<b>_</b>dataroom</h1>

<p align="center">
  Verschlüsselter Dateiaustausch zwischen zwei Rechnern per HTTPS. Eine Python-Datei, kein SMB, keine Cloud.<br>
  Läuft unter macOS, Windows und Linux.
</p>

<p align="center">
  Deutsch · <a href="README.md">English</a>
</p>

---

## Wozu

Wer ein paar Dateien zwischen Mac und Windows-PC bewegen will (zum Beispiel beim Neuaufsetzen von Rechnern), landet meist bei SMB-Freigaben, USB-Sticks oder einem Cloud-Dienst. `hatch_dataroom` startet auf einem Rechner einen kleinen HTTPS-Server; der andere Rechner öffnet ihn im Browser oder mit `curl`. Alles ist durch ein Passwort geschützt, die Verbindung ist verschlüsselt, und der Server beendet sich von selbst, wenn er nicht mehr gebraucht wird.

## Funktionen

- **Eine Datei, nur Standardbibliothek.** Zum Starten ist kein `pip install` nötig.
- **HTTPS, standardmäßig nur TLS 1.3** (selbstsigniertes Zertifikat wird beim ersten Start erzeugt; der SHA-256-Fingerabdruck wird ausgegeben, damit du ihn mit der Browser-Warnung vergleichen kannst).
- **Passwort-Login** (Zufallspasswort beim Start, oder dein eigenes über `TRANSFER_PASSWORD` / `--prompt`).
- **QR-Code-Anmeldung fürs Smartphone:** Code im Terminal scannen und angemeldet sein, ohne Tippen. Der Code enthält ein Einmal-Token, 30 Minuten gültig.
- **Browser-Oberfläche:** Hochladen (Drag and Drop, Dateien oder Ordner), Herunterladen, Umbenennen, Löschen, neuer Ordner, SHA-256 pro Datei.
- **ZIP-Downloads**, normal oder **AES-256-verschlüsselt** (öffnen mit 7-Zip, Keka oder WinZip).
- **`curl`-tauglich:** Upload, Download und Prüfsumme aus Skripten.
- **Sichere Voreinstellungen:** nur lokales Netz, Sperre bei Fehlversuchen, Rate- und Verbindungslimits, blockierte ausführbare Upload-Typen, Audit-Log, automatischer Stopp nach 30 Minuten Inaktivität.

## Screenshots

| Login | QR-Code im Terminal |
|:--:|:--:|
| <img src="img/login.png" alt="Login-Seite" width="380"> | <img src="img/qr-terminal.png" alt="Terminal mit QR-Code" width="380"> |

| Dateiliste | Dialog für verschlüsseltes ZIP |
|:--:|:--:|
| <img src="img/listing.png" alt="Dateiliste" width="380"> | <img src="img/encrypted-zip-dialog.png" alt="Dialog für verschlüsseltes ZIP" width="380"> |

## Schnellstart

```bash
git clone https://github.com/NoAuthZone/hatch_dataroom.git
cd hatch_dataroom
python3 hatch_dataroom.py
```

Unter Windows: `py hatch_dataroom.py` oder `python hatch_dataroom.py`.

Beim Start gibt das Skript Adresse, Passwort, Zertifikat-Fingerabdruck und einen QR-Code aus:

```
Address:  https://192.168.1.20:9001/
Password: ********************
SHA-256:  AB:CD:...
```

1. Auf dem anderen Rechner die Adresse im Browser öffnen.
2. Den Fingerabdruck mit dem in der Browser-Warnung vergleichen, dann fortfahren.
3. Passwort eingeben (oder den QR-Code mit dem Smartphone scannen).

Hochgeladene Dateien landen in einem neuen Ordner `hatch-JJJJMMTT-HHMMSS` neben dem Skript (er wird wieder entfernt, wenn er leer bleibt). Mit `--dir ORDNER` wählst du einen anderen.

## QR-Code-Anmeldung

Der QR-Code im Terminal enthält die Serveradresse und ein **Einmal-Token** im URL-Fragment (`https://IP:9001/#t=...`):

- **30 Minuten** gültig und **nur einmal** nutzbar
- das Fragment wird vom Browser nie an den Server gesendet, landet also in keinem Log; die Login-Seite entfernt es sofort aus der Adressleiste
- ein falsches, abgelaufenes oder schon benutztes Token zählt wie ein falsches Passwort (die Sperre greift)
- der normale Passwort-Login funktioniert weiterhin; `--no-qr` schaltet den Code ab (dann wird auch kein Token erzeugt)

Das Smartphone muss im selben Netz sein wie der Rechner. Beim ersten Aufruf erscheint eine Zertifikatwarnung, weil das Zertifikat selbstsigniert ist; einmal bestätigen.

## Verschlüsseltes ZIP

Im Browser **Selected as encrypted ZIP** oder **This folder as encrypted ZIP** wählen. Ein Dialog schlägt ein zufälliges Passwort mit 20 Zeichen vor (oder tippe ein eigenes, 8 bis 128 Zeichen). Das Passwort wird nicht gespeichert und per POST übertragen, nie in einer URL.

- Format: **WinZip AES-256 (AE-2)**, mit Deflate komprimiert, per HMAC-SHA1 abgesichert
- Dateinamen und Ordnerstruktur bleiben lesbar, nur die Inhalte sind verschlüsselt
- Der Windows-Explorer und das Archivprogramm von macOS können AES-ZIPs nicht öffnen, nutze [7-Zip](https://www.7-zip.org/) oder [Keka](https://www.keka.io/)

AES gehört nicht zur Python-Standardbibliothek. Das Skript wählt deshalb automatisch die schnellste verfügbare Variante (das ZIP ist in allen Fällen identisch):

| Variante | Geschwindigkeit | Voraussetzung |
|---|---|---|
| Paket `cryptography` | sehr schnell | installiert (optional) |
| OpenSSL von Python selbst (über `ctypes`) | sehr schnell | gefunden und Selbsttest bestanden |
| Eingebautes Pure-Python-AES | etwa 1 MB/s | immer vorhanden |

Die aktive Variante steht beim Start in der Ausgabe (`encrypted ZIP: AES via ...`).

Mit `curl`:

```bash
curl --cacert cert.pem -u :PW \
     --data-urlencode password=ZIPPASSWORT -d path=/ -d zip=a.txt -d zip=sub \
     https://IP:9001/__zip -o files.zip
```

Ohne `zip=` wird der ganze Ordner gepackt.

## curl verwenden

Es gibt keinen Benutzernamen; lass ihn leer (`-u :PW`).

```bash
# hochladen
curl --cacert cert.pem -u :PW -T file.zip https://IP:9001/file.zip
# herunterladen
curl --cacert cert.pem -u :PW -O https://IP:9001/file.zip
# Prüfsumme
curl --cacert cert.pem -u :PW "https://IP:9001/file.zip?sha256"
```

`cert.pem` entsteht beim ersten Start neben dem Skript; kopiere sie auf den anderen Rechner oder vergleiche den Fingerabdruck.

## Optionen

| Option | Bedeutung |
|---|---|
| `--dir ORDNER` | Datenraum-Ordner (Standard: neuer `hatch-JJJJMMTT-HHMMSS` neben dem Skript) |
| `--port PORT` | Standard `9001` |
| `--bind ADRESSE` | Standard `0.0.0.0` |
| `--allow NETZ` | Nur diese IP/dieses Subnetz zulassen, z. B. `192.168.1.0/24` (wiederholbar). Standard: nur lokales Netz. `--allow any` erlaubt jede Adresse |
| `--no-ask` | Beim Start nicht nach der Client-IP fragen |
| `--tls12` | Auch TLS 1.2 erlauben (Standard: nur TLS 1.3) |
| `--on-conflict MODUS` | Upload auf vorhandenen Namen: `rename` (Standard), `fail` (HTTP 409) oder `overwrite` |
| `--idle-minutes N` | Nach N Minuten ohne Aktivität beenden (Standard 30, `0` = aus) |
| `--once` | Nach der ersten abgeschlossenen Übertragung beenden |
| `--read-only` | Nur Downloads |
| `--block-ext LISTE` | Diese Upload-Typen ablehnen (Standard: ausführbare Dateien, Skripte, Installer, Makro-Dokumente, Link-Dateien; `none` = aus) |
| `--max-conn N` | Offene Verbindungen pro Client-Adresse (Standard 20, `0` = aus) |
| `--rate N` | Anfragen pro Sekunde und Client-Adresse (Standard 30, `0` = aus) |
| `--prompt` | Passwort abfragen statt zu erzeugen |
| `--max-mb N` | Maximale Upload-Größe in MB (Standard 2048) |
| `--session-hours N` | Lebensdauer der Browser-Sitzung (Standard 8) |
| `--log DATEI` / `--no-log` | Audit-Log (Standard `./hatch.log`) |
| `--no-qr` | Keinen QR-Code ausgeben |
| `--new-cert` | Zertifikat neu erzeugen (z. B. nach IP-Wechsel) |

Das Passwort lässt sich auch über die Umgebungsvariable `TRANSFER_PASSWORD` setzen.

## Sicherheitshinweise

- Gedacht für ein vertrauenswürdiges lokales Netz und kurze Sitzungen, nicht fürs offene Internet.
- Fünf falsche Passwörter sperren die Client-Adresse für 60 Sekunden; wiederholte Sperren verdoppeln die Zeit bis maximal eine Stunde.
- Versteckte Dateien (Namen mit `.` am Anfang) und die eigenen Dateien des Skripts werden weder aufgelistet noch ausgeliefert.
- Das Sitzungs-Cookie ist `HttpOnly`, `Secure`, `SameSite=Strict`; Downloads werden mit einer abgeschotteten Content-Security-Policy ohne Skripte ausgeliefert.
- Jede Anmeldung, jeder Upload, Download und jedes ZIP steht im Audit-Log.
- Ein selbstsigniertes Zertifikat schützt vor Mitlesen, aber nur, wenn du beim ersten Kontakt den Fingerabdruck prüfst.

## Voraussetzungen

- Python 3.8 oder neuer (entwickelt und getestet mit Python 3.13)
- Für das Zertifikat: das Kommandozeilenprogramm `openssl` **oder** `pip install cryptography`
- Ein Programm für AES-ZIPs (7-Zip, Keka, WinZip), wenn du verschlüsselte ZIP-Downloads nutzt

## Projekt

Repository: <https://github.com/NoAuthZone/hatch_dataroom/>
