<div align="center">

<img src="images/cleargate-icon.png" width="108" height="108" alt="ClearGate 아이콘" />

# ClearGate

**macOS의 "손상되어 열 수 없음" 경고를 원클릭으로 해제하고 백그라운드 잔여 프로세스 없이 깔끔하게 종료되는 미니멀 유틸리티.**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![8개 언어](https://img.shields.io/badge/언어-8개%20언어-34C759?style=flat-square)
![100% 오프라인](https://img.shields.io/badge/네트워크-100%25%20오프라인-5856D6?style=flat-square)
[![라이선스: MITNC-1.1](https://img.shields.io/badge/라이선스-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

[English](../README.md) · [简体中文](README.zh-Hans.md) · [繁體中文](README.zh-Hant.md) · [日本語](README.ja.md) · **한국어** · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md)

</div>

---

## 스크린샷

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/ko/01-home.png" width="440" alt="ClearGate 드롭 화면" />
      <br />
      <sub><b>드래그 앤 드롭</b> — 군더더기 없는 깔끔한 시작 화면</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/ko/02-unlock.png" width="440" alt="ClearGate 자동 검사 및 원클릭 해제" />
      <br />
      <sub><b>즉시 진단</b> — 격리 속성, 코드 서명, 칩 아키텍처 자동 분석</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/ko/03-success.png" width="440" alt="ClearGate 해제 완료" />
      <br />
      <sub><b>앱 열고 즉시 종료</b> — 백그라운드 프로세스 잔류 없음</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/ko/04-inspector.png" width="440" alt="ClearGate 투명 명령 검사기" />
      <br />
      <sub><b>투명한 명령어 로그</b> — 유효한 기존 서명을 유지하며 모든 단계 확인</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/ko/05-settings.png" width="440" alt="ClearGate 설정 및 개인정보 정리" />
  <br />
  <sub><b>네이티브 macOS 설정</b> — 전역 단축키, Finder 확장, 시크릿 모드, 원클릭 로컬 데이터 삭제</sub>
</div>

---

## 주요 기능

- **원클릭 잠금 해제 및 깔끔한 종료** — `.app`, `.dmg`, `.pkg`, 프레임워크, 플러그인 또는 Mach-O 바이너리를 드롭해 한 번에 복구하고 바로 앱을 연 뒤 종료합니다. 메뉴 막대 상주는 **기본 비활성화**입니다.
- **최소 파괴 스마트 복구** — 기존 코드 서명이 온전하고 유효한 경우 불필요한 재서명을 건너뛰고 `uchg` 잠금과 `com.apple.quarantine`만 제거해 원래의 개발자 서명, 공증, TCC/키체인 권한을 보존합니다. 서명이 없거나 손상된 앱만 하위 구성 요소부터 단계적으로 재서명합니다.
- **읽기 전용 DMG 앱 복사 및 해제** — 마운트된 DMG 안의 앱을 자동 감지하여 **응용 프로그램으로 복사 후 해제** 버튼을 제공합니다. 덮어쓰기 전 확인, 쓰기 가능 시 휴지통 우선 이동, `0700` 스테이징 및 원자적 교체를 지원합니다.
- **다중 대상 일괄 해제** — 여러 앱을 한 번에 드롭하면 실시간 진행률(`X / N`)과 통합 요약, 실패 항목만 재시도하는 일괄 복구 흐름으로 전환됩니다.
- **Apple Silicon Rosetta 2 누락 감지** — Intel 전용(`x86_64`) 앱을 감지하고 Apple 사용권 동의 확인 후 `softwareupdate`를 통해 Rosetta 2 설치를 안내합니다.
- **모든 명령어 투명 공개** — 실행 전후의 `chflags`, `xattr`, `chmod`, `codesign` 명령과 종료 코드, 소요 시간을 한눈에 확인하고 복사할 수 있습니다.
- **개인정보 보호(시크릿 모드 및 자가 정리)** — 100% 로컬 오프라인 실행, 텔레메트리 없음. 기록을 남기지 않는 **시크릿 모드**와 삭제 전 모든 설정·기록·시스템 통합을 지우는 **삭제 후 종료**를 제공합니다.
- **네이티브 macOS 통합 및 8개 언어** — 내장 Finder 오른쪽 클릭 확장, 서비스 메뉴, 전역 단축키(`⌥⌘S` / `⌃⌥⌘R`), 로컬 토큰 인증 `cleargate://` URL Scheme 및 8개 언어 UI 지원.

---

## 요구 사항 및 빌드

- **macOS 13.0 (Ventura)** 이상
- **Xcode / Swift 5.10+** Command Line Tools

```bash
# 전체 단위 테스트 실행 (28개 테스트)
swift test

# 프로젝트 루트에 ClearGate.app 직접 빌드
bash Scripts/build_app.sh

# 빌드 후 /Applications/ClearGate.app에 원자적으로 설치
bash Scripts/build_app.sh --install

# 선택 사항: Apple Developer ID 인증서로 서명 (Hardened Runtime + 타임스탬프)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

> **참고:** 기본 빌드는 로컬 사용을 위한 Ad-Hoc 서명(`-`) 및 Hardened Runtime을 사용합니다.

---

## 동작 원리 및 보안 경계

ClearGate는 macOS 기본 시스템 도구만 투명하게 호출하며 시스템 디렉터리를 변경하지 않습니다.

| 단계 | macOS 기본 도구 | 설명 |
| :--- | :--- | :--- |
| 잠금 해제 | `/usr/bin/chflags -RP -- nouchg` | 변경 불가(`uchg`) 플래그 제거 |
| 격리 제거 | `/usr/bin/xattr -rds com.apple.quarantine --` | 다운로드 격리 확장 속성 삭제 |
| 실행 권한 복원 | `/bin/chmod -h -- +x` | 누락된 실행 비트 복구 |
| 검증 / 단계별 재서명 | `/usr/bin/codesign` | 유효한 기존 서명 보존, 손상/미서명 시에만 하위부터 재서명 |
| DMG 앱 복사 | `/usr/bin/ditto` + `renamex_np` | `0700` 스테이징, SUID/SGID 제거, 커널 수준 원자 교체 |
| Rosetta 2 (선택) | `/usr/sbin/softwareupdate --install-rosetta` | 사용자 라이선스 동의 후 설치 |

- `/System`, `/Applications`, 홈 디렉터리, `/dev` 등 보호 경로, 심볼릭 링크 탈출, FIFO/장치 파일, SUID/SGID 바이너리 및 `Info*.plist` 경로 순회를 차단합니다.
- 관리자 권한이 필요한 작업은 단일 인증 프롬프트로 묶고 root 측에서 TOCTOU 재검증을 수행합니다.
- 외부 `cleargate://` 호출은 사용자 전용 `0600` 로컬 브리지 토큰으로 검증합니다.

---

## 깔끔한 제거 (잔여 파일 없음)

1. ClearGate → **설정** → **개인정보 보호 및 정리** → **삭제 후 종료**를 클릭합니다.
2. `ClearGate.app`을 휴지통으로 이동한 뒤 휴지통을 비웁니다.

---

## 라이선스

ClearGate는 **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)**(`SPDX-License-Identifier: LicenseRef-MITNC-1.1`)에 따라 배포됩니다. 전문은 [LICENSE](../LICENSE)를 확인하세요.
