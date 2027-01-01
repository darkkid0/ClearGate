<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="Icône ClearGate" />

# ClearGate

**Utilitaire macOS minimaliste pour déverrouiller les apps « endommagées » — puis quitter proprement sans aucun processus en arrière-plan.**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8 Langues](https://img.shields.io/badge/Langues-8-34C759?style=flat-square)
![100% Hors ligne](https://img.shields.io/badge/R%C3%A9seau-100%25%20Hors%20ligne-5856D6?style=flat-square)
[![Licence : MITNC-1.1](https://img.shields.io/badge/Licence-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · [简体中文](README.zh-Hans.md) · [繁體中文](README.zh-Hant.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · **Français** · [Español](README.es.md)

</div>

---

## Captures d’écran

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/fr/01-home.png" width="440" alt="Zone de dépôt ClearGate" />
      <br />
      <sub><b>Déposer et déverrouiller</b> — Interface épurée sans distraction</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/fr/02-unlock.png" width="440" alt="Analyse ClearGate" />
      <br />
      <sub><b>Diagnostic instantané</b> — Quarantaine, signature et architecture</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/fr/03-success.png" width="440" alt="Déverrouillage terminé" />
      <br />
      <sub><b>Ouvrir et quitter proprement</b> — Aucun processus résiduel</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/fr/04-inspector.png" width="440" alt="Inspecteur de commandes ClearGate" />
      <br />
      <sub><b>Commandes transparentes</b> — Étapes vérifiables et préservation de signature</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/fr/05-settings.png" width="440" alt="Réglages et confidentialité ClearGate" />
  <br />
  <sub><b>Réglages natifs</b> — Raccourcis globaux, extension Finder, mode privé et nettoyage complet</sub>
</div>

---

## Fonctionnalités clés

- **Déverrouillage en 1 clic et sortie propre** — Déposez une app `.app`, `.dmg`, `.pkg`, un framework, un plug-in ou un binaire Mach-O, réparez en un clic, ouvrez l’app et quittez. L’icône de barre des menus est **désactivée par défaut**.
- **Réparation intelligente non destructive** — Si la signature d’origine est déjà valide, ClearGate évite toute resignature inutile et retire uniquement `uchg` et `com.apple.quarantine`, préservant l’identifiant développeur, la notarisation et les autorisations TCC/Trousseau. Seules les apps non signées ou altérées sont resignées de bas en haut.
- **Copie et déverrouillage depuis un DMG en lecture seule** — Détecte les apps dans un DMG monté et propose **Copier dans Applications et déverrouiller** avec zone de staging `0700`, confirmation explicite avant remplacement et installation atomique.
- **Traitement par lot multi-cibles** — Déposez plusieurs apps à la fois avec progression en direct (`X / N`), résumé unifié et nouvelle tentative ciblée sur les échecs.
- **Détection Rosetta 2 sur Apple Silicon** — Identifie les apps Intel uniquement (`x86_64`) lorsque Rosetta 2 manque et guide son installation via `softwareupdate` après accord de licence Apple.
- **Transparence totale des commandes** — Chaque commande (`chflags`, `xattr`, `chmod`, `codesign`) est prévisualisable, journalisée avec son code de sortie et copiable en un clic.
- **Confidentialité et auto-nettoyage** — 100 % hors ligne, zéro télémétrie. Inclut un **Mode privé** (aucun historique enregistré) et **Effacer et quitter** pour supprimer réglages, historique, jeton local, ouverture à la session et extension Finder avant désinstallation.
- **Intégration native macOS et 8 langues** — Extension Finder intégrée, menu Services, raccourcis globaux (`⌥⌘S` / `⌃⌥⌘R`), schéma d’URL `cleargate://` protégé par jeton local et interface traduite en 8 langues.

---

## Prérequis et compilation

- **macOS 13.0 (Ventura)** ou ultérieur
- **Xcode / Swift 5.10+** Command Line Tools

```bash
# Lancer tous les tests unitaires (28 tests)
swift test

# Compiler ClearGate.app à la racine du dépôt
bash Scripts/build_app.sh

# Compiler et installer de manière atomique dans /Applications/ClearGate.app
bash Scripts/build_app.sh --install

# Optionnel : signer avec votre certificat Apple Developer ID (Hardened Runtime + horodatage)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

---

## Fonctionnement et sécurité

| Étape | Outil système macOS | Rôle |
| :--- | :--- | :--- |
| Déverrouillage | `/usr/bin/chflags -RP -- nouchg` | Supprime le verrouillage immuable (`uchg`) |
| Retrait de quarantaine | `/usr/bin/xattr -rds com.apple.quarantine --` | Supprime l’attribut de quarantaine |
| Permissions d’exécution | `/bin/chmod -h -- +x` | Restaure les bits exécutables manquants |
| Vérification / Resignature | `/usr/bin/codesign` | Préserve les signatures valides ; resigne uniquement si nécessaire |
| Copie d’app DMG | `/usr/bin/ditto` + `renamex_np` | Staging privé `0700`, retrait SUID/SGID, remplacement atomique |
| Rosetta 2 (optionnel) | `/usr/sbin/softwareupdate --install-rosetta` | Installation uniquement après confirmation de la licence |

ClearGate rejette les répertoires système protégés, les liens symboliques sortants, les FIFO/périphériques, les binaires SUID/SGID et toute traversée de chemin dans `Info*.plist`, et authentifie `cleargate://` via un jeton local `0600`.

---

## Désinstallation propre (zéro résidu)

1. Ouvrez ClearGate → **Réglages** → **Confidentialité et nettoyage** → cliquez sur **Effacer et quitter**.
2. Placez `ClearGate.app` dans la Corbeille puis videz-la.

---

## Licence

ClearGate est distribué sous **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). Voir [LICENSE](../LICENSE).
