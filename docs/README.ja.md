<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="ClearGate アイコン" />

# ClearGate

**macOS の「壊れているため開けません」をワンクリックで解除し、バックグラウンドに残らずクリーンに終了するミニマル修復ツール。**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8 言語](https://img.shields.io/badge/言語-8%20言語対応-34C759?style=flat-square)
![完全オフライン](https://img.shields.io/badge/ネットワーク-100%25%20オフライン-5856D6?style=flat-square)
[![ライセンス: MITNC-1.1](https://img.shields.io/badge/ライセンス-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · [简体中文](README.zh-Hans.md) · [繁體中文](README.zh-Hant.md) · **日本語** · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md)

</div>

---

## スクリーンショット

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/ja/01-home.png" width="440" alt="ClearGate ドロップ画面" />
      <br />
      <sub><b>ドラッグ＆ドロップ</b> — シンプルで迷わないメイン画面</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/ja/02-unlock.png" width="440" alt="ClearGate 自動検査とワンクリック解除" />
      <br />
      <sub><b>自動診断</b> — 隔離属性・コード署名・アーキテクチャを即時検査</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/ja/03-success.png" width="440" alt="ClearGate 修復完了" />
      <br />
      <sub><b>アプリを開いて終了</b> — バックグラウンド常駐ゼロ</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/ja/04-inspector.png" width="440" alt="ClearGate コマンド透明表示" />
      <br />
      <sub><b>コマンド完全透明</b> — 有効な既存署名を保持しつつ詳細を確認</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/ja/05-settings.png" width="440" alt="ClearGate 設定とプライバシー" />
  <br />
  <sub><b>ネイティブ設定</b> — ショートカット、Finder 連携、シークレットモード、一括データ削除</sub>
</div>

---

## 主な機能

- **ワンクリック解除＆クリーン終了** — `.app`、`.dmg`、`.pkg`、フレームワーク、プラグイン、Mach-O バイナリをドロップしてワンクリックで修復。デフォルトではメニューバー常駐を**オフ**にし、終了後にプロセスを残しません。
- **最小破壊スマート修復** — 既存のコード署名が有効で破損していない場合、不要な再署名をスキップして `uchg` ロックと `com.apple.quarantine` のみを除去し、開発者署名・公証・TCC／キーチェーン権限を保持します。未署名や破損アプリのみボトムアップで再署名します。
- **読み取り専用 DMG からのコピー＆解除** — マウント済み DMG 内のアプリを検知し、「アプリケーションへコピーして解除」ボタンを自動表示。上書き前の確認ダイアログ、`0700` 隔離ステージング、権限がある場合のゴミ箱優先移動とアトミック置換に対応しています。
- **複数ファイルの一括解除** — 複数のアプリを同時にドロップすると「全 N 件を一括解除」モードに切り替わり、進捗表示（`X / N`）と失敗項目のみの再試行が可能です。
- **Apple Silicon 向け Rosetta 2 未インストール検知** — Intel 専用（`x86_64`）アプリを検出し、Apple のライセンス同意確認後に `softwareupdate` で Rosetta 2 をガイド付きインストールできます。
- **コマンドの完全な透明性** — 実行するすべてのコマンド（`chflags`、`xattr`、`chmod`、`codesign`）を事前プレビュー＆実行後ログで閲覧・コピー可能。
- **プライバシー重視（シークレットモード＆完全削除）** — 100% オフライン動作・テレメトリ一切なし。履歴を残さない**シークレットモード**と、アンインストール前にすべてのローカルデータ・設定・システム連携を一掃する**削除して終了**を搭載。
- **macOS ネイティブ統合＆8 言語対応** — Finder 右クリック拡張、サービスメニュー、グローバルショートカット（`⌥⌘S` / `⌃⌥⌘R`）、ローカル認証トークン付き `cleargate://` URL Scheme、8 言語 UI を標準搭載。

---

## 動作環境とビルド方法

- **macOS 13.0 (Ventura)** 以降
- **Xcode / Swift 5.10+** Command Line Tools

```bash
# 全ユニットテストを実行（28 テスト）
swift test

# リポジトリ直下に ClearGate.app をビルド
bash Scripts/build_app.sh

# ビルドして /Applications/ClearGate.app へアトミックにインストール
bash Scripts/build_app.sh --install

# 任意：独自の Apple Developer ID 証明書で署名（Hardened Runtime + タイムスタンプ）
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

> **注記**：デフォルトビルドはローカル利用向けの Ad-Hoc 署名（`-`）＋ Hardened Runtime です。

---

## 仕組みとセキュリティ設計

ClearGate は macOS 標準コマンドのみを透明に呼び出し、システム領域への常駐物や改変を行いません。

| 処理内容 | 使用する macOS 標準コマンド | 役割 |
| :--- | :--- | :--- |
| ロック解除 | `/usr/bin/chflags -RP -- nouchg` | 変更不可（`uchg`）フラグを解除 |
| 隔離属性の除去 | `/usr/bin/xattr -rds com.apple.quarantine --` | ダウンロード隔離属性を削除 |
| 実行権限の修復 | `/bin/chmod -h -- +x` | 欠落した実行ビットを復元 |
| 検証 / 段階再署名 | `/usr/bin/codesign` | 有効な署名は保持、未署名・破損時のみボトムアップ再署名 |
| DMG アプリのコピー | `/usr/bin/ditto` + `renamex_np` | `0700` ステージング、SUID/SGID 除去、アトミック置換 |
| Rosetta 2（任意） | `/usr/sbin/softwareupdate --install-rosetta` | ユーザー同意後に Rosetta 2 をインストール |

- `/System`、`/Applications`、ホームディレクトリ、`/dev` などの保護パス、シンボリックリンク脱出、FIFO／デバイスファイル、SUID/SGID バイナリ、`Info*.plist` のパストラバーサルを厳格に拒否します。
- 管理者権限が必要な処理は 1 回の認証に集約し、root 側でも TOCTOU 再検証を実施します。
- 外部からの `cleargate://` 呼び出しはユーザー専用の `0600` ローカルトークンで検証し、未認証リンクによるサイレント実行を防止します。

---

## クリーンなアンインストール

1. ClearGate → **設定** → **プライバシーとクリーンアップ** → **削除して終了** をクリックします。
2. `ClearGate.app` をゴミ箱へ移動して空にします。

履歴・設定・トークン・ログイン項目・内蔵 Finder 拡張がすべて消去され、システムに一切残りません。

---

## ライセンス

ClearGate は **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`）のもとで提供されます。全文は [LICENSE](../LICENSE) を参照してください。
