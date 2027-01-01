<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="ClearGate 图标" />

# ClearGate

**极简 macOS「已损坏」应用一键解锁工具 —— 干干净净，用完即退，不留后台进程。**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8 种语言](https://img.shields.io/badge/多语言-8%20种语言-34C759?style=flat-square)
![完全离线](https://img.shields.io/badge/网络-100%25%20离线-5856D6?style=flat-square)
[![协议: MITNC-1.1](https://img.shields.io/badge/协议-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · **简体中文** · [繁體中文](README.zh-Hant.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md)

</div>

---

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hans/01-home.png" width="440" alt="ClearGate 拖放主页" />
      <br />
      <sub><b>拖入即用</b> —— 极简无干扰的主界面</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hans/02-unlock.png" width="440" alt="ClearGate 自动检测与一键解锁" />
      <br />
      <sub><b>自动诊断</b> —— 即时检测隔离属性、代码签名与芯片架构</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hans/03-success.png" width="440" alt="ClearGate 解锁完成" />
      <br />
      <sub><b>打开应用并退出</b> —— 柔和转场提示，不留常驻进程</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/zh-Hans/04-inspector.png" width="440" alt="ClearGate 底层命令透明检视" />
      <br />
      <sub><b>底层命令透明</b> —— 单层详情面板，保留原有有效签名</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/zh-Hans/05-settings.png" width="440" alt="ClearGate 设置与隐私清理" />
  <br />
  <sub><b>原生 macOS 设置</b> —— 全局快捷键、访达右键集成、无痕模式与一键清理退出</sub>
</div>

---

## 核心特性

- **一键解锁，用完即退** —— 拖入 `.app`、`.dmg`、`.pkg`、框架、插件或 Mach-O 二进制文件，一键修复后即可直接打开应用并彻底退出。默认**关闭**菜单栏常驻，零后台残留。
- **最小破坏式智能修复** —— 若应用原有签名有效且完整，自动跳过破坏性重签名，仅清除 `uchg` 锁定和 `com.apple.quarantine` 隔离属性，保留原开发者签名、公证状态及系统隐私/钥匙串授权；仅对无签名或签名损坏的应用逐层重签并清洗受限 Entitlements。
- **只读 DMG 应用一键复制并解锁** —— 自动识别位于只读镜像（DMG）内的应用，提供「复制到应用程序并解锁」一键流；支持覆盖前显式确认、有权限时优先移入废纸篓、以及私有 `0700` 暂存与原子替换。
- **多目标批量解锁** —— 一次拖入多个应用时自动切换为「一键解锁全部 N 项」，显示实时进度（`第 X / N 项`）、统一汇总结果并支持仅重试失败项目。
- **Apple Silicon 缺少 Rosetta 2 检测** —— 在 M 系列芯片 Mac 上自动识别仅支持 Intel (`x86_64`) 且未安装 Rosetta 2 的应用，确认 Apple 协议后可一键调用系统 `softwareupdate` 安装。
- **全步骤底层命令透明可查** —— 执行前即可预览底层命令（`chflags`、`xattr`、`chmod`、`codesign`），执行后完整展示退出码、耗时与输出，支持一键复制脚本。
- **隐私优先：无痕模式与卸载前自清理** —— 100% 本地离线运行，零遥测；支持在设置中开启**无痕模式**（不记录新历史），卸载前可点击**清理并退出**一键清除本地配置、历史记录、开机启动与访达扩展注册。
- **深度系统集成与 8 国语言** —— 内嵌访达右键扩展、系统「服务」菜单、可自定义全局快捷键（`⌥⌘S` / `⌃⌥⌘R`）、受本地令牌保护的 `cleargate://` URL Scheme，内置简中、繁中、英、日、韩、德、法、西 8 种语言。

---

## 环境要求与源码编译

- **macOS 13.0 (Ventura)** 及以上版本
- **Xcode / Swift 5.10+** 命令行工具

```bash
# 运行完整单元测试（28 项安全、引擎与多语言测试）
swift test

# 直接编译 ClearGate.app 到本项目根目录
bash Scripts/build_app.sh

# 编译并原子安装到 /Applications/ClearGate.app
bash Scripts/build_app.sh --install

# 可选：使用自有 Apple Developer ID 证书签名（启用 Hardened Runtime 与时间戳）
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

> **说明**：默认编译采用 Ad-Hoc (`-`) 签名并启用 Hardened Runtime，适合本地编译与个人自用。

---

## 底层原理与安全边界

ClearGate 仅调用 macOS 原生系统工具，不注入任何系统守护进程或修改系统目录：

| 步骤 | 调用的 macOS 原生命令 | 作用说明 |
| :--- | :--- | :--- |
| 解除锁定 | `/usr/bin/chflags -RP -- nouchg` | 移除不可变（`uchg`）锁定标记 |
| 移除隔离 | `/usr/bin/xattr -rds com.apple.quarantine --` | 清除系统下载隔离属性 |
| 修复权限 | `/bin/chmod -h -- +x` | 补齐主二进制文件缺失的执行权限 |
| 验证 / 逐层重签 | `/usr/bin/codesign` | 优先保留原有有效签名；仅在损坏或无签名时自底向上重签 |
| 复制只读 DMG 应用 | `/usr/bin/ditto` + `renamex_np` | `0700` 隔离暂存、剥离 SUID/SGID、内核级原子替换 |
| 安装 Rosetta 2（可选） | `/usr/sbin/softwareupdate --install-rosetta` | 经用户明确同意许可协议后安装 |

**内建安全防护：**
- 拒绝修改系统保护路径（`/`、`/System`、`/Applications`、用户主目录、`/dev` 等）、拒绝符号链接逃逸、FIFO/设备特殊文件、SUID/SGID 二进制及 `Info*.plist` 路径穿越。
- 需提权操作合并为单次管理员密码弹窗，并在 root 侧执行二次 TOCTOU 安全复核。
- `cleargate://` 外部调用使用本机 `0600` 随机令牌鉴权，未授权链接仅允许载入检测，绝不静默执行或启动应用。

---

## 彻底卸载（零残留）

1. 打开 ClearGate → **设置** → **隐私与数据清理** → 点击 **清理并退出**。
2. 将 `ClearGate.app` 拖入废纸篓并清空即可。

本地偏好设置、历史记录、鉴权令牌、登录项及内嵌访达扩展均会彻底清理，不留任何系统残留。

---

## 开源协议

ClearGate 使用 **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`），完整条款请参阅 [LICENSE](../LICENSE)。
