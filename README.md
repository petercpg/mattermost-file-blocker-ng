# Mattermost File Blocker NG

[![CI](https://github.com/petercpg/mattermost-file-blocker-ng/actions/workflows/ci.yml/badge.svg)](https://github.com/petercpg/mattermost-file-blocker-ng/actions/workflows/ci.yml)
[![Mattermost 11.7 ESR](https://img.shields.io/badge/Mattermost-11.7%20ESR-blue.svg)](https://mattermost.com)

The plugin blocks unsafe file uploads in Mattermost. The plugin uses the `FileWillBeUploaded` hook. The plugin runs on the server. The plugin requires Mattermost 11.7 ESR or a later version. The plugin builds on the official [mattermost-plugin-starter-template](https://github.com/mattermost/mattermost-plugin-starter-template). The plugin blocks malicious executables, disguised extensions, and ClickFix phishing scripts. The plugin supports English and Traditional Chinese messages.

## Filter modes

The plugin checks the file extension first. The default mode is blacklist mode.

In blacklist mode, the plugin blocks the extensions in `BlockedExtensions`. The default list is:

`exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm, svg`

SVG is not only an image. SVG is an XML document. SVG can contain scripts.

In whitelist mode, the plugin allows only the extensions in `AllowedExtensions`. A whitelist match passes only the extension check. The other checks still run.

Each level of a file name counts. The plugin blocks `ClickFix_Update.pdf.bat` because one level is `bat`.

## Smart format checks

Smart format checks read file content. The checks are off by default. Set `EnableDeepInspection` to `true` to start the checks. When the checks run, each checkbox controls one format.

- **Executable content.** The plugin reads the magic number at offset 0. The plugin detects Windows PE (`MZ`), Linux ELF, macOS Mach-O, and Windows shortcut (`LNK`).
- **Script content.** The plugin reads the first 512 bytes. The plugin detects a Unix shebang and common Windows attack strings. Examples are `@echo off`, `powershell.exe -enc`, `certutil`, and `mshta`.
- **Macro content.** The plugin blocks macro-enabled formats by extension: `docm`, `dotm`, `xlsm`, `xlsb`, `xltm`, `xlam`, `pptm`, `potm`, `ppam`, `vsdm`, `vssm`, `vstm`. The extension check reads no content. The plugin also looks for `vbaProject.bin` in `docx`, `xlsx`, and `pptx` files. For `doc`, `xls`, and `ppt` files, the plugin looks for the `_VBA_PROJECT` stream in OLE data. For ODF files, the plugin flags entries under `Basic/` or `Scripts/`.
- **HTML content.** The plugin blocks a file when the first 512 bytes contain `<html>`, `<!DOCTYPE html>`, or `<script>`.
- **Non-ZIP archive content.** The plugin detects RAR, 7z, and CAB files by magic number. The plugin does not open these files. ZIP files use ZIP inspection instead.

The plugin blocks a file when the content is an executable or a script but the name uses a different extension. The block applies even when the extension is not in the blacklist. A file with an honest name follows the blacklist rule.

Extension-only mode reads zero bytes. Deep inspection reads the first 1 MiB for web and desktop uploads. The session path reads the full file from storage. The size limit is `MaxFileSize` (default 50 MB).

## ZIP inspection

The plugin detects a ZIP file by the `PK` magic number, not by the extension. A ZIP file named `.txt` still passes through ZIP inspection. ZIP inspection checks the name of each entry. ZIP inspection also sniffs the content of each entry. The plugin checks nested ZIP files to a depth of 3.

There is no 10 MB limit. The size limit is the server `MaxFileSize` (default 50 MB). Decompression has a budget. The budget is `MaxFileSize`. The plugin rejects the whole archive when the budget runs out.

Zip bomb check: the plugin reads the central directory before decompression. The plugin adds the declared sizes and computes the ratio. The plugin rejects the archive when the total size exceeds 1 GB or the ratio exceeds 100:1. When the central directory reports wrong sizes, the entry read fails and the plugin rejects the archive.

`MaxZipEntries` limits the entries in one archive. The default limit is 1000. A value of 0 means no limit. The plugin checks the limit right after it opens the archive.

## Encrypted archives

`BlockEncryptedArchives` blocks encrypted archives. The setting is off by default. One encrypted entry blocks the whole archive.

The plugin detects encryption in ZIP files by flag bit 0 in the central directory. The plugin detects encryption in RAR files by the header. The plugin detects encryption in 7z files by the AES marker in the tail header. CAB files have no encryption mechanism. The plugin does not check CAB files for encryption.

When the setting is off, the plugin skips encrypted entries. The plugin still checks the entry names against the extension rule.

## Exemptions

System administrators bypass the checks when `AllowSystemAdmins` is true. The default value is true. `ExemptChannelIDs` lists channel IDs that bypass the checks. Use a comma-separated list.

## Per-channel extension rules

`ChannelRules` sets extension rules for one channel. The setting uses JSON. The key is the channel ID. The value has `mode` and `extensions`. The value can also have a `name`. The name is only a label.

```json
{
  "a1b2c3d4e5f6g7h8i9j0k1l2m3": {
    "mode": "whitelist",
    "extensions": ["pdf", "docx", "png"]
  }
}
```

A channel rule replaces the global rule for that channel. The rule covers the extension check only. Deep inspection and ZIP inspection still use the global settings. ZIP entries use the same effective rule as the outer file.

The plugin applies the rules in this order: system administrator exemption, channel exemption, channel rule, global rule. Direct messages and group messages use the global rule.

An empty extensions array is literal. An empty whitelist blocks all files. An empty blacklist blocks no files. To use the global rule, remove the channel from `ChannelRules`.

Bad JSON makes all channels use the global rule. One bad rule makes only that channel use the global rule. The plugin writes a `LogWarn` entry for bad rules.

Use `/fileblocker status` in a channel to copy the channel ID. The status shows the effective rule for the channel.

## Commands

Only system administrators can use these commands.

- `/fileblocker status` — Show the effective rule for the current channel.
- `/fileblocker test <filename>` — Simulate the upload of a file name. The command shows the result under the channel rule and under the global rule. The command shows the reason for each result. A channel without a rule shows only the global result. An exempt channel reports the exemption.
- `/fileblocker help` — Show the command list.

## Rejection messages and logs

The plugin shows a rejection message when it blocks a file. `CustomRejectMessage` sets a custom message. The message supports `{{filename}}`, `{{extension}}`, and `{{reason}}`. An empty value uses the built-in message in the user language.

Zip bomb and encrypted archive rejections use their own messages. These messages ignore the custom template. The plugin writes a structured audit log entry when it blocks a file.

## Settings

Install and enable the plugin. Then open **System Console > Plugins > File Blocker NG** to set the options.

| Setting | Key | Default | Description |
| :--- | :--- | :--- | :--- |
| Enable File Blocker | `EnableBlocker` | `true` | Start or stop the plugin checks |
| Filtering Mode | `FilterMode` | `blacklist` | `blacklist` or `whitelist` |
| Blocked File Extensions | `BlockedExtensions` | `exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm, svg` | Extensions to block in blacklist mode. Leave empty to block nothing by name; copy the recommended list from the help text. |
| Allowed File Extensions | `AllowedExtensions` | `pdf, doc, docx, xls, xlsx, ppt, pptx, png, jpg, jpeg, gif, txt, zip` | Extensions to allow in whitelist mode. Leave empty to allow nothing by name; copy the recommended list from the help text. |
| Per-Channel Extension Rules | `ChannelRules` | `""` | Channel rules in JSON format |
| Smart Format Checking | `EnableDeepInspection` | `false` | Read file content for format checks |
| Block executable content | `BlockExecutables` | `true` | Block PE, ELF, Mach-O, LNK content |
| Block script content | `BlockScripts` | `true` | Block shebang and ClickFix strings in the first 512 bytes |
| Block macro content | `BlockOfficeMacros` | `true` | Block macro-enabled formats by extension, VBA macros, ODF macro entries |
| Block HTML content | `BlockHTML` | `true` | Block HTML pages in the first 512 bytes |
| Block non-ZIP archive content | `BlockArchives` | `true` | Block RAR, 7z, CAB by magic number |
| Inspect Inside ZIP Archives | `InspectZipArchives` | `true` | Scan names and content inside ZIP files |
| Block Encrypted Archives | `BlockEncryptedArchives` | `false` | Block archives with encrypted entries |
| Maximum ZIP Entries | `MaxZipEntries` | `1000` | Entry limit per archive (0 = no limit) |
| Exempt System Administrators | `AllowSystemAdmins` | `true` | System administrators bypass the checks |
| Exempt Channel IDs | `ExemptChannelIDs` | `""` | Channels that bypass the checks (comma-separated) |
| Custom Rejection Message | `CustomRejectMessage` | `""` | Custom message (empty = built-in message) |

## Build

### Requirements

- Go 1.24 or a later version
- Mattermost Server 11.7 ESR or a later version
- GNU Make

### Commands

Run `make test` to run all unit tests. Run `make server` to build the server binary for Linux, macOS, and Windows. Run `make dist` to build the install package. The package appears in `dist/` as `mattermost-file-blocker-ng-X.Y.Z.tar.gz`. Run `make clean` to remove build output.

Release bundles are split per platform and language (`make dist-all`): a universal bundle carries five server binaries and can exceed reverse-proxy upload limits (HTTP 413) in front of the Mattermost server. Download the bundle matching your server platform and preferred settings language, for example `mattermost-file-blocker-ng-X.Y.Z-zh-TW-linux-amd64.tar.gz`. `make dist` still builds the universal bundle for local use.

The `version` in `plugin.json` is a permanent `0.0.0-dev` placeholder, not the release version. Releases are versioned by git tag: the release workflow stamps the tag version into the bundle at build time, so nobody has to bump `plugin.json` before tagging. Use `make patch`, `make minor` or `make major` to compute and push the next release tag. A locally built bundle therefore carries version `0.0.0-dev`; remove an installed release build before installing a local build over it.

## Install

1. Run `make dist`.
2. Sign in to the Mattermost System Console.
3. Open **Plugins > Plugin Management**.
4. Select the package in the **Upload Plugin** section.
5. Select **Upload**.
6. Find **File Blocker NG** in the plugin list.
7. Select **Enable**.
8. Open **Plugins > File Blocker NG** to set the rules.
