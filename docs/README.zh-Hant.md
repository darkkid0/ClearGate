<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="ClearGate 圖示" />

# ClearGate

**極簡 macOS「已損毀」應用程式一鍵解鎖工具 —— 乾淨俐落，用完即結束，不留背景程序。**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8 種語言](https://img.shields.io/badge/多語言-8%20種語言-34C759?style=flat-square)
![完全離線](https://img.shields.io/badge/網路-100%25%20離線-5856D6?style=flat-square)
[![授權: MITNC-1.1](https://img.shields.io/badge/授權-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · [简体中文](README.zh-Hans.md) · **繁體中文** · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md)

</div>

---

## 介面預覽

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hant/01-home.png" width="440" alt="ClearGate 拖放主畫面" />
      <br />
      <sub><b>拖入即用</b> —— 純淨無干擾的主介面</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hant/02-unlock.png" width="440" alt="ClearGate 自動偵測與一鍵解鎖" />
      <br />
      <sub><b>自動診斷</b> —— 即時偵測隔離屬性、程式碼簽章與晶片架構</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hant/03-success.png" width="440" alt="ClearGate 解鎖完成" />
      <br />
      <sub><b>開啟應用程式並結束</b> —— 柔和轉場提示，不留常駐程序</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hant/04-inspector.png" width="440" alt="ClearGate 底層指令透明檢視" />
      <br />
      <sub><b>底層指令透明</b> —— 單層詳情面板，保留原有有效簽章</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/zh-Hant/05-settings.png" width="440" alt="ClearGate 設定與隱私權清理" />
  <br />
  <sub><b>原生 macOS 設定</b> —— 全域快速鍵、Finder 延伸功能、無痕模式與一鍵清理結束</sub>
</div>

---

## 核心特色

- **一鍵解鎖，用完即結束** —— 拖入 `.app`、`.dmg`、`.pkg`、框架、外掛或 Mach-O 執行檔，一鍵修復後即可開啟應用程式並徹底結束。預設**關閉**選單列常駐，零背景殘留。
- **最小破壞式智慧修復** —— 若原有程式碼簽章有效且完整，自動略過破壞性重簽，僅移除 `uchg` 鎖定與 `com.apple.quarantine` 隔離屬性，保留原開發者簽章、公證狀態與系統隱私權／鑰匙圈授權；僅針對無簽章或簽章損毀的套件逐層重簽並清理受限 Entitlements。
- **唯讀 DMG 應用程式一鍵複製並解鎖** —— 自動偵測位於唯讀磁碟映像（DMG）中的應用程式，提供「複製到應用程式並解鎖」一鍵流程，支援覆蓋前確認、具寫入權限時優先移至垃圾桶，以及 `0700` 私有暫存與原子取代。
- **多項目批次解鎖** —— 一次拖入多個應用程式即自動切換為「一鍵解鎖全部 N 項」，顯示即時進度（`第 X / N 項`）、統一彙整結果並支援重試失敗項目。
- **Apple Silicon 缺少 Rosetta 2 偵測** —— 在 Apple Silicon Mac 上自動辨識僅含 Intel (`x86_64`) 架構且尚未安裝 Rosetta 2 的應用程式，同意 Apple 軟體授權條款後可一鍵透過 `softwareupdate` 安裝。
- **全步驟底層指令透明可稽核** —— 執行前可預覽底層指令（`chflags`、`xattr`、`chmod`、`codesign`），執行後完整呈現結束碼、耗時與輸出，並支援一鍵複製指令稿。
- **隱私優先：無痕模式與解除安裝前自清理** —— 100% 本機離線執行，零遙測；可開啟**無痕模式**（不記錄新歷史），解除安裝前按一下**清除並結束**即可一次清除本機設定、歷史記錄、登入項目與 Finder 延伸功能。
- **原生系統整合與 8 種語言** —— 內嵌 Finder 右鍵延伸功能、系統「服務」選單、可自訂全域快速鍵（`⌥⌘S` / `⌃⌥⌘R`）、受本機權杖保護的 `cleargate://` URL Scheme，內建 8 種語言。

---

## 系統需求與從原始碼編譯

- **macOS 13.0 (Ventura)** 以上版本
- **Xcode / Swift 5.10+** 命令列工具

```bash
# 執行完整單元測試（28 項安全、引擎與多語言測試）
swift test

# 直接編譯 ClearGate.app 至專案根目錄
bash Scripts/build_app.sh

# 編譯並原子安裝至 /Applications/ClearGate.app
bash Scripts/build_app.sh --install

# 選用：以自有 Apple Developer ID 憑證簽章（啟用 Hardened Runtime 與時間戳記）
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

> **說明**：預設編譯採用 Ad-Hoc (`-`) 簽章並啟用 Hardened Runtime，適合本機編譯與個人自用。

---

## 運作原理與安全邊界

ClearGate 僅呼叫 macOS 原生系統工具，不常駐背景服務亦不寫入系統目錄：

| 步驟 | 呼叫的 macOS 原生工具 | 用途說明 |
| :--- | :--- | :--- |
| 解除鎖定 | `/usr/bin/chflags -RP -- nouchg` | 清除不可變更（`uchg`）鎖定旗標 |
| 移除隔離 | `/usr/bin/xattr -rds com.apple.quarantine --` | 移除下載檔案的系統隔離屬性 |
| 修復權限 | `/bin/chmod -h -- +x` | 補齊主執行檔缺少的執行權限 |
| 驗證 / 逐層重簽 | `/usr/bin/codesign` | 優先保留原有有效簽章；僅在損毀或未簽章時自底向上重簽 |
| 複製唯讀 DMG 應用 | `/usr/bin/ditto` + `renamex_np` | `0700` 隔離暫存、剝離 SUID/SGID、核心層級原子取代 |
| 安裝 Rosetta 2（選用） | `/usr/sbin/softwareupdate --install-rosetta` | 經使用者明確同意授權條款後安裝 |

**內建安全機制：**
- 拒絕修改系統保護路徑（`/`、`/System`、`/Applications`、使用者家目錄、`/dev` 等），並攔截符號連結逃逸、FIFO／裝置特殊檔、SUID/SGID 執行檔與 `Info*.plist` 路徑穿越。
- 需管理員權限的步驟合併為單次密碼確認，並於 root 端執行二次 TOCTOU 安全查核。
- `cleargate://` 外部呼叫透過本機 `0600` 隨機權杖驗證，未授權連結僅允許載入偵測，絕不靜默執行或開啟應用程式。

---

## 徹底解除安裝（零殘留）

1. 開啟 ClearGate → **設定** → **隱私權與資料清理** → 按一下 **清除並結束**。
2. 將 `ClearGate.app` 拖進垃圾桶並清空即可。

本機偏好設定、歷史記錄、權杖、登入啟動與內嵌 Finder 延伸功能皆會徹底清除，不留殘留檔案。

---

## 授權條款

ClearGate 採用 **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`），完整條款請參閱 [LICENSE](../LICENSE)。
