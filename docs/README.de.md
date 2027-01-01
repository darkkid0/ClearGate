<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="ClearGate Icon" />

# ClearGate

**Minimalistisches macOS-Werkzeug zum Entsperren „beschädigter“ Apps — sauber beenden, null Hintergrundprozesse.**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8 Sprachen](https://img.shields.io/badge/Sprachen-8-34C759?style=flat-square)
![100% Offline](https://img.shields.io/badge/Netzwerk-100%25%20Offline-5856D6?style=flat-square)
[![Lizenz: MITNC-1.1](https://img.shields.io/badge/Lizenz-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · [简体中文](README.zh-Hans.md) · [繁體中文](README.zh-Hant.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · **Deutsch** · [Français](README.fr.md) · [Español](README.es.md)

</div>

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/de/01-home.png" width="440" alt="ClearGate Startansicht" />
      <br />
      <sub><b>Ablegen & Entsperren</b> — Aufgeräumter Einstieg ohne Ballast</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/de/02-unlock.png" width="440" alt="ClearGate Analyse" />
      <br />
      <sub><b>Sofortanalyse</b> — Quarantäne, Signatur & Architektur auf einen Blick</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/de/03-success.png" width="440" alt="ClearGate Entsperrung abgeschlossen" />
      <br />
      <sub><b>App öffnen & sauber beenden</b> — Kein dauerhafter Hintergrundprozess</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/de/04-inspector.png" width="440" alt="ClearGate Befehlsinspektor" />
      <br />
      <sub><b>Transparente Befehle</b> — Prüfbare Schritte mit Signaturerhalt</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/de/05-settings.png" width="440" alt="ClearGate Einstellungen & Datenschutz" />
  <br />
  <sub><b>Native Einstellungen</b> — Kurzbefehle, Finder-Integration, Inkognito-Modus & Komplettbereinigung</sub>
</div>

---

## Hauptfunktionen

- **1-Klick Entsperren & sauber beenden** — Ziehen Sie `.app`, `.dmg`, `.pkg`, Frameworks, Plugins oder Mach-O-Binaries hinein, entsperren Sie mit einem Klick und beenden Sie vollständig. Das Menüleisten-Symbol ist **standardmäßig deaktiviert**.
- **Minimalinvasive Smart-Reparatur** — Ist die bestehende Codesignatur bereits gültig, überspringt ClearGate eine Neusignierung und entfernt nur `uchg`-Sperren sowie `com.apple.quarantine`, sodass Entwickler-ID, Notarisierung, TCC- und Schlüsselbundrechte erhalten bleiben. Nur unsignierte oder beschädigte Bundles werden von innen nach außen neu signiert.
- **Kopieren & Entsperren aus schreibgeschützten DMGs** — Erkennt Apps in gemounteten DMGs und bietet **In Programme kopieren & entsperren** mit `0700`-Staging, ausdrücklicher Überschreibungsbestätigung und atomarem Tausch.
- **Stapelverarbeitung für mehrere Objekte** — Mehrere Apps gleichzeitig ablegen, mit Fortschrittsanzeige (`X / N`) entsperren und fehlgeschlagene Einträge gezielt wiederholen.
- **Rosetta 2-Erkennung auf Apple Silicon** — Erkennt reine Intel-Apps (`x86_64`) ohne installiertes Rosetta 2 und bietet geführte Installation via `softwareupdate` nach Lizenzbestätigung.
- **Volle Befehls-Transparenz** — Jeder zugrundeliegende Befehl (`chflags`, `xattr`, `chmod`, `codesign`) wird vorab angezeigt, protokolliert und lässt sich mit einem Klick kopieren.
- **Datenschutz & Selbstbereinigung** — 100 % offline, null Telemetrie. Mit **Inkognito-Modus** (kein Verlauf) und **Löschen & beenden** zur rückstandsfreien Entfernung aller lokalen Daten, Einstellungen und Integrationen vor dem Deinstallieren.
- **Native macOS-Integration & 8 Sprachen** — Eingebettete Finder-Kontextmenü-Erweiterung, macOS-Dienste, globale Kurzbefehle (`⌥⌘S` / `⌃⌥⌘R`), Token-geschütztes `cleargate://`-URL-Schema und 8 integrierte Sprachen.

---

## Voraussetzungen & Kompilieren

- **macOS 13.0 (Ventura)** oder neuer
- **Xcode / Swift 5.10+** Command Line Tools

```bash
# Vollständige Unit-Test-Suite ausführen (28 Tests)
swift test

# ClearGate.app direkt im Projektverzeichnis bauen
bash Scripts/build_app.sh

# Bauen und atomar nach /Applications/ClearGate.app installieren
bash Scripts/build_app.sh --install

# Optional: mit eigenem Apple Developer ID-Zertifikat signieren (Hardened Runtime + Zeitstempel)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

---

## Funktionsweise & Sicherheitsgrenzen

| Schritt | macOS-Systemwerkzeug | Zweck |
| :--- | :--- | :--- |
| Sperren lösen | `/usr/bin/chflags -RP -- nouchg` | Entfernt `uchg`-Schreibschutz-Flags |
| Quarantäne entfernen | `/usr/bin/xattr -rds com.apple.quarantine --` | Löscht das Download-Quarantäne-Attribut |
| Ausführrechte setzen | `/bin/chmod -h -- +x` | Stellt fehlende Ausführrechte wieder her |
| Prüfen / Neusignieren | `/usr/bin/codesign` | Bewahrt gültige Signaturen; signiert nur bei Bedarf neu |
| DMG-App kopieren | `/usr/bin/ditto` + `renamex_np` | `0700`-Staging, SUID/SGID-Bereinigung, atomare Installation |
| Rosetta 2 (optional) | `/usr/sbin/softwareupdate --install-rosetta` | Installation erst nach ausdrücklicher Zustimmung |

ClearGate blockiert geschützte Systempfade, Symlink-Ausbrüche, FIFOs/Gerätedateien, SUID/SGID-Dateien sowie `Info*.plist`-Pfad-Traversal und sichert `cleargate://`-Aufrufe durch ein lokales `0600`-Bridge-Token ab.

---

## Rückstandsfreie Deinstallation

1. ClearGate → **Einstellungen** → **Datenschutz & Bereinigung** → **Löschen & beenden** wählen.
2. `ClearGate.app` in den Papierkorb ziehen und diesen leeren.

---

## Lizenz

ClearGate steht unter der **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). Vollständiger Lizenztext in [LICENSE](../LICENSE).
