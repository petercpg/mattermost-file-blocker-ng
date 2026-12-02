# Mattermost File Blocker NG Plugin

[![CI](https://github.com/petercpg/mattermost-file-blocker-ng/actions/workflows/ci.yml/badge.svg)](https://github.com/petercpg/mattermost-file-blocker-ng/actions/workflows/ci.yml)
[![Mattermost 11.7 ESR](https://img.shields.io/badge/Mattermost-11.7%20ESR-blue.svg)](https://mattermost.com)

**Mattermost File Blocker NG** 是一款專為企業安全設計的 Mattermost 伺服器端外掛。外掛基於官方 [mattermost-plugin-starter-template](https://github.com/mattermost/mattermost-plugin-starter-template) 樣板開發，最低相容支援 **Mattermost 11.7 ESR** 及其以上版本。

透過 Mattermost 核心的 `FileWillBeUploaded` 掛鉤，本外掛能即時攔截未經授權的檔案上傳，有效防禦惡意可執行檔投遞、偽裝副檔名繞過、以及近年氾濫的 **ClickFix / 社交工程指令檔釣魚攻擊**。全功能內建多語言（i18n）支援（繁體中文、英文等）。

---

## 🛡️ 核心防禦能力與特色

1. **雙重過濾模式**
   - **黑名單模式（預設）**：阻擋常見高風險副檔名（`.exe`, `.bat`, `.cmd`, `.sh`, `.ps1`, `.vbs`, `.js`, `.lnk`, `.html`, `.jar`, `.chm`, 巨集檔案 `.docm`/`.xlsm`/`.pptm` 等）。
   - **白名單模式（嚴格資安）**：僅允許特定副檔名（如 `.pdf`, `.png`, `.jpg`, `.docx` 等），其餘一律攔截。白名單命中只代表副檔名那一項通過，其他檢查（智慧格式、ZIP 內層）照各自開關跑，偽裝檔不會因為副檔名在白名單就放行。

2. **多層與雙重副檔名分析**
   - 精準防範攻擊者常用之詐騙後綴（如 `ClickFix_Update.pdf.bat`、`invoice.doc.ps1`）。只要檔名任一層級命中黑名單即判定違規。

3. **檔案特徵偵測（智慧格式檢查，預設關閉）**
   - **可執行檔特徵探測**：檢查檔案開頭的魔數，精準識別 Windows PE（`MZ`）、Linux ELF、macOS Mach-O 與 Windows 捷徑（`LNK`）。即使惡意程式改名為 `.txt` 或 `.pdf` 亦無所遁形。
   - **Shebang 與腳本特徵嗅探**：只掃檔案前 512 個位元組，偵測 Unix Shebang（`#!/bin/sh`、`#!/bin/bash`）與常見 Windows 批次/PowerShell 攻擊特徵碼（如 `@echo off`、`powershell.exe -enc`、`certutil`、`mshta`）。512 個位元組之後的關鍵字掃不到，檔案會被當成文字檔，內容要使用者自己注意。
   - **Office 巨集偵測**：新格式文件（docx/xlsx/pptx）看裡面有沒有 `vbaProject.bin`；舊格式文件（doc/xls/ppt）看 OLE 裡面有沒有 `_VBA_PROJECT` 串流。
   - **HTML 釣魚頁偵測**：前 512 個位元組出現 `<html>`、`<!DOCTYPE html>` 或 `<script>` 就擋，改名成 `.txt` 的釣魚頁也擋。
   - **非 ZIP 壓縮檔偵測**：認 RAR、7z、CAB 的魔數就擋，不解壓縮。ZIP 不走這一項，走下面的 ZIP 內層檢查。
   - 以上五種格式各有一個勾選，管理員勾了才擋那種內容；沒勾的格式不擋，偽裝的也不擋。
   - **內容與檔名不一致就擋**：檔案內容是執行檔或腳本，但檔名不是對應的副檔名（例如 PE 改名 `.pdf`），即使管理員把 `exe` 從黑名單拿掉也會擋；檔名誠實的檔案（真的 `.exe`）則照黑名單決定。
   - **成本**：只開副檔名比對時完全不讀檔案內容。開了智慧檢查，網頁/桌面上傳只讀前 1 MiB；斷點續傳（session）路徑要整檔從儲存拉回來，上限是伺服器的 MaxFileSize（預設 50 MB）。

4. **ZIP 壓縮包內嵌掃描與 zip bomb 檢查**
   - 許多 ClickFix 攻擊會將惡意腳本壓縮為 `.zip` 傳遞。本外掛可自動解析 ZIP Central Directory，若包內藏有黑名單副檔名，**整包直接阻擋**。
   - 判斷依據是檔案內容的 `PK` 魔數，不是副檔名：改名成 `.txt` 的 ZIP 照樣掃，`.ZIP` 大寫也照樣掃。包內檔案除了比副檔名，還會嗅探內容（改名成 `.txt` 的 PE 也擋，巨集、HTML、RAR/7z/CAB 照格式勾選擋），巢狀 ZIP 會跟著掃三層。
   - **沒有 10 MB 上限**：壓縮檔多大都檢查，大小上限是伺服器自己的 MaxFileSize（預設 50 MB）。解壓縮的工作量有預算（也是 MaxFileSize），預算用完整包拒絕。
   - **Zip bomb 檢查**：解壓縮之前先讀 Central Directory，加總宣告的解壓後大小、算整包壓縮比；總大小超過 1 GB 或壓縮比超過 100:1 就整包拒絕，回傳專用的拒絕訊息，log 另外帶總大小跟壓縮比。巢狀炸彈每層各算各的。中央目錄說謊（宣告的大小跟實際不符）時，讀 entry 會失敗，整包一樣拒絕；預算則是第二道防線。

5. **細緻豁免機制**
   - 支援系統管理員（System Admins）免受限制。
   - 支援指定頻道 ID 豁免（例如專屬 IT 測試頻道）。

6. **友善回饋與即時審計**
   - 阻擋時向使用者展示自訂提示，支援動態變數：`{{filename}}`、`{{extension}}`、`{{reason}}`。Zip bomb 有專用的拒絕訊息，不走自訂模板。
   - 伺服器端結構化 Audit Log 記錄。

---

## ⚙️ 後台設定說明

安裝並啟用外掛後，系統管理員可前往 **System Console > Plugins > File Blocker NG** 進行配置：

| 設定項目 | 鍵值 (Key) | 預設值 | 說明 |
| :--- | :--- | :--- | :--- |
| **Enable File Blocker** | `EnableBlocker` | `true` | 是否啟用檔案攔截功能 |
| **Filtering Mode** | `FilterMode` | `blacklist` | 檢查模式：`blacklist`（黑名單）或 `whitelist`（白名單） |
| **Smart Format Checking** | `EnableDeepInspection` | `false` | 是否讀檔案內容做格式檢查（執行檔、腳本、巨集、HTML、壓縮檔）。關閉時只比副檔名，不讀檔案 |
| **Block executable content** | `BlockExecutables` | `true` | 內容是執行檔（PE、ELF、Mach-O、LNK）就擋，改名偽裝的也擋 |
| **Block script content** | `BlockScripts` | `true` | 前 512 byte 有 shebang 或 ClickFix 關鍵字就擋 |
| **Block Office macro content** | `BlockOfficeMacros` | `true` | Office 文件帶 VBA 巨集就擋（docx 看 `vbaProject.bin`，doc 看 `_VBA_PROJECT`） |
| **Block HTML content** | `BlockHTML` | `true` | 前 512 byte 像 HTML 頁面就擋 |
| **Block non-ZIP archive content** | `BlockArchives` | `true` | 內容是 RAR、7z、CAB 就擋（認魔數，不解壓縮；ZIP 不算在這裡） |
| **Inspect Inside ZIP Archives** | `InspectZipArchives` | `true` | 是否掃描 ZIP 壓縮包內部的檔案名稱與內容，含 zip bomb 檢查 |
| **Blocked Extensions** | `BlockedExtensions` | `exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm` | 封鎖的副檔名清單（逗號分隔，不分大小寫） |
| **Allowed Extensions** | `AllowedExtensions` | `pdf, doc, docx, xls, xlsx, ppt, pptx, png, jpg, jpeg, gif, txt, zip` | 白名單模式下允許的副檔名清單 |
| **Exempt System Administrators** | `AllowSystemAdmins` | `true` | 系統管理員是否豁免檔案上傳限制 |
| **Exempt Channel IDs** | `ExemptChannelIDs` | `""` | 豁免檢查的頻道 ID（逗號分隔） |
| **Custom Rejection Message** | `CustomRejectMessage` | `""`（留空自動依使用者語系呈現繁中或英文） | 阻擋時向使用者呈現的自訂錯誤訊息（留空啟用自動多語系；zip bomb 不走這個模板） |

---

## 🛠️ 開發與編譯指南

### 環境需求
- **Go**: 1.24+ 或 1.26+（已驗證支援最新 Go 版本）
- **Mattermost Server**: 11.7 ESR 以上版本
- **GNU Make**

### 常用命令

```bash
# 1. 執行所有單元測試
make test

# 2. 跨平台編譯伺服器端二進位檔 (Linux, Darwin, Windows)
make server

# 3. 產出正式外掛安裝包 (dist/mattermost-file-blocker-ng-X.Y.Z.tar.gz)
make dist

# 4. 清理構建產物
make clean
```

---

## 📦 安裝步驟

### 繁體中文步驟
1. 執行 `make dist`。系統會在 `dist/` 產出安裝套件。
2. 登入 Mattermost 系統主控台（**System Console**）。
3. 前往 **Plugins > Plugin Management**。
4. 在 **Upload Plugin** 區塊選取 `dist/mattermost-file-blocker-ng-X.Y.Z.tar.gz`。
5. 點擊 **Upload** 進行上傳。
6. 在外掛清單中找到 **File Blocker NG**。
7. 點擊 **Enable** 啟用外掛。
8. 前往左側選單的 **File Blocker NG** 配置安全性規則。

### English Procedure
1. Run the command `make dist`.
2. Sign in to the Mattermost System Console.
3. Go to **Plugins > Plugin Management**.
4. In the **Upload Plugin** section, select `dist/mattermost-file-blocker-ng-X.Y.Z.tar.gz`.
5. Select **Upload**.
6. Find **File Blocker NG** in the installed plugins list.
7. Select **Enable**.
8. Go to **Plugins > File Blocker NG** to configure the security policy.
