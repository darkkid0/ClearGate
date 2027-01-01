<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="Icono de ClearGate" />

# ClearGate

**Utilidad minimalista para macOS que desbloquea apps «dañadas» en un clic y sale limpiamente sin procesos en segundo plano.**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8 Idiomas](https://img.shields.io/badge/Idiomas-8-34C759?style=flat-square)
![100% Sin conexión](https://img.shields.io/badge/Red-100%25%20Sin%20conexi%C3%B3n-5856D6?style=flat-square)
[![Licencia: MITNC-1.1](https://img.shields.io/badge/Licencia-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · [简体中文](README.zh-Hans.md) · [繁體中文](README.zh-Hant.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · **Español**

</div>

---

## Capturas de pantalla

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/es/01-home.png" width="440" alt="Pantalla principal de ClearGate" />
      <br />
      <sub><b>Arrastra y desbloquea</b> — Inicio limpio y sin distracciones</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/es/02-unlock.png" width="440" alt="Inspección instantánea" />
      <br />
      <sub><b>Diagnóstico inmediato</b> — Cuarentena, firma y arquitectura</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/es/03-success.png" width="440" alt="Desbloqueo completado" />
      <br />
      <sub><b>Abrir app y salir</b> — Sin procesos residentes en segundo plano</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/es/04-inspector.png" width="440" alt="Inspector de comandos transparente" />
      <br />
      <sub><b>Comandos transparentes</b> — Pasos auditables conservando la firma válida</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/es/05-settings.png" width="440" alt="Ajustes y privacidad de ClearGate" />
  <br />
  <sub><b>Ajustes nativos</b> — Atajos globales, integración con Finder, modo incógnito y limpieza total</sub>
</div>

---

## Características principales

- **Desbloqueo en un clic y salida limpia** — Arrastra cualquier `.app`, `.dmg`, `.pkg`, framework, complemento o binario Mach-O, desbloquea con un clic, abre la app y sal por completo. El icono en la barra de menús está **desactivado por defecto**.
- **Reparación inteligente mínima** — Cuando la firma original ya es válida, ClearGate evita refirmar innecesariamente y solo elimina bloqueos `uchg` y `com.apple.quarantine`, conservando el ID de desarrollador, la notarización y los permisos de TCC/Llavero. Solo las apps sin firma o alteradas se refirman de abajo hacia arriba.
- **Copiar y desbloquear desde DMG de solo lectura** — Detecta apps dentro de imágenes DMG montadas y ofrece **Copiar a Aplicaciones y desbloquear** con staging privado `0700`, confirmación explícita antes de sobrescribir y reemplazo atómico.
- **Procesamiento por lotes** — Arrastra varias apps a la vez para desbloquearlas con progreso en tiempo real (`X / N`), resumen unificado y reintento solo para los fallos.
- **Detección de Rosetta 2 en Apple Silicon** — Detecta apps exclusivas de Intel (`x86_64`) cuando falta Rosetta 2 y guía su instalación mediante `softwareupdate` tras aceptar la licencia de Apple.
- **Transparencia total de comandos** — Previsualiza, audita y copia cada comando subyacente (`chflags`, `xattr`, `chmod`, `codesign`) con códigos de salida y tiempos.
- **Privacidad y autolimpieza** — 100 % sin conexión y sin telemetría. Incluye **Modo incógnito** (sin historial) y **Borrar y salir** para eliminar ajustes, historial, token local, inicio automático y extensión de Finder antes de desinstalar.
- **Integración nativa en macOS y 8 idiomas** — Extensión integrada de Finder, menú Servicios, atajos globales (`⌥⌘S` / `⌃⌥⌘R`), esquema `cleargate://` protegido por token local y 8 idiomas incluidos.

---

## Requisitos y compilación

- **macOS 13.0 (Ventura)** o posterior
- **Xcode / Swift 5.10+** Command Line Tools

```bash
# Ejecutar toda la suite de pruebas unitarias (28 pruebas)
swift test

# Compilar ClearGate.app en la raíz del proyecto
bash Scripts/build_app.sh

# Compilar e instalar de forma atómica en /Applications/ClearGate.app
bash Scripts/build_app.sh --install

# Opcional: firmar con tu certificado Apple Developer ID (Hardened Runtime + sello de tiempo)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

---

## Cómo funciona y límites de seguridad

| Paso | Herramienta nativa de macOS | Función |
| :--- | :--- | :--- |
| Desbloquear banderas | `/usr/bin/chflags -RP -- nouchg` | Elimina el bloqueo inmutable (`uchg`) |
| Quitar cuarentena | `/usr/bin/xattr -rds com.apple.quarantine --` | Elimina el atributo de cuarentena |
| Restaurar ejecución | `/bin/chmod -h -- +x` | Restaura permisos de ejecución faltantes |
| Verificar / Refirmar | `/usr/bin/codesign` | Conserva firmas válidas; refirma solo si está dañada o sin firma |
| Copiar app desde DMG | `/usr/bin/ditto` + `renamex_np` | Staging privado `0700`, limpieza SUID/SGID y reemplazo atómico |
| Rosetta 2 (opcional) | `/usr/sbin/softwareupdate --install-rosetta` | Se instala únicamente tras confirmar la licencia |

ClearGate rechaza rutas protegidas del sistema, enlaces simbólicos salientes, FIFO/dispositivos, binarios SUID/SGID y recorridos de ruta en `Info*.plist`, y autentica `cleargate://` con un token local `0600`.

---

## Desinstalación limpia (sin residuos)

1. Abre ClearGate → **Ajustes** → **Privacidad y limpieza** → haz clic en **Borrar y salir**.
2. Arrastra `ClearGate.app` a la Papelera y vacíala.

---

## Licencia

ClearGate se distribuye bajo la **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). Consulta el texto completo en [LICENSE](../LICENSE).
