package filter

import (
	"path/filepath"
	"strings"
)

// FilterMode defines filtering strategy: blacklist or whitelist
type FilterMode string

const (
	ModeBlacklist FilterMode = "blacklist"
	ModeWhitelist FilterMode = "whitelist"
)

// FormatChecks are the content formats smart detection can block. Each one
// is an independent checkbox under smart detection: when a format is
// unchecked, that content type is not blocked, disguised or not. These apply
// wherever content is sniffed: the top-level deep inspection and the ZIP
// entry content sniffing alike.
type FormatChecks struct {
	Executable  bool
	Script      bool
	OfficeMacro bool
	HTML        bool
	Archive     bool
}

// CheckConfig holds normalized filtering criteria
type CheckConfig struct {
	Enabled              bool
	Mode                 FilterMode
	BlockedExtensions    map[string]struct{}
	AllowedExtensions    map[string]struct{}
	EnableDeepInspection bool
	InspectZipArchives   bool
	Formats              FormatChecks
}

// CheckResult contains file validation outcome
type CheckResult struct {
	Allowed    bool
	ReasonKey  string
	ReasonArgs map[string]string
	Reason     string
	Violation  string
	// ZipBomb is set when the archive was rejected by the zip-bomb check
	// (declared uncompressed total over 1 GB, or whole-archive ratio over
	// 100:1). ZipBombTotal and ZipBombRatio carry the numbers for the log.
	ZipBomb      bool
	ZipBombTotal int64
	ZipBombRatio float64
	// ZipBudgetExhausted is set when the archive was rejected because the
	// decompression budget ran out before every entry could be sniffed.
	ZipBudgetExhausted bool
	// ZipInconsistent is set when the archive was rejected because an entry
	// could not be read: the central directory disagrees with the actual
	// content, so the archive cannot be verified.
	ZipInconsistent bool
}

// NormalizeExtension cleans and converts an extension to canonical form (lowercase, no leading dot).
func NormalizeExtension(ext string) string {
	ext = strings.TrimSpace(strings.ToLower(ext))
	ext = strings.TrimPrefix(ext, ".")
	return ext
}

// ExtractExtensions extracts single and multi-level extensions from a filename.
// E.g. "report.pdf.exe" returns ["exe", "pdf.exe"]
// A trailing dot is stripped by Windows on save, so "evil.bat." is really
// "evil.bat": the dot is removed before splitting, or the check would miss it.
func ExtractExtensions(filename string) []string {
	cleanName := strings.TrimRight(filepath.Base(strings.TrimSpace(filename)), ".")
	parts := strings.Split(cleanName, ".")
	if len(parts) <= 1 {
		return nil
	}

	exts := make([]string, 0, 2)
	// Last extension: e.g. "exe"
	lastExt := NormalizeExtension(parts[len(parts)-1])
	if lastExt != "" {
		exts = append(exts, lastExt)
	}

	// Double extension if present: e.g. "pdf.exe" or "tar.gz"
	if len(parts) > 2 {
		doubleExt := NormalizeExtension(parts[len(parts)-2] + "." + parts[len(parts)-1])
		if doubleExt != "" {
			exts = append(exts, doubleExt)
		}
	}

	if len(exts) == 0 {
		return nil
	}

	return exts
}

// honestExecutableExtensions are extensions that honestly declare executable
// content. A file whose content sniffs as an executable is blocked unless its
// name carries one of these, in which case the denylist decides (see
// ValidateFile step 3).
var honestExecutableExtensions = map[string]struct{}{
	"exe": {}, "dll": {}, "com": {}, "scr": {}, "cpl": {}, "ocx": {}, "sys": {}, "drv": {},
}

// honestScriptExtensions are extensions that honestly declare script content.
// Same rule as above: content sniffing blocks disguised scripts, honestly
// named scripts follow the denylist.
var honestScriptExtensions = map[string]struct{}{
	"bat": {}, "cmd": {}, "sh": {}, "bash": {}, "ps1": {}, "psm1": {},
	"vbs": {}, "js": {}, "hta": {}, "pl": {}, "py": {}, "rb": {}, "php": {},
}

// honestMacroExtensions are extensions that honestly declare macro content.
// Only the macro-enabled OOXML formats qualify: a legacy .doc/.xls/.ppt
// does not declare macros by name, so one carrying VBA is treated as
// disguised and blocked by the macro check.
var honestMacroExtensions = map[string]struct{}{
	"docm": {}, "xlsm": {}, "pptm": {},
}

// honestHTMLExtensions are extensions that honestly declare HTML content.
var honestHTMLExtensions = map[string]struct{}{
	"html": {}, "htm": {},
}

// honestArchiveExtensions are extensions that honestly declare a non-ZIP
// archive.
var honestArchiveExtensions = map[string]struct{}{
	"rar": {}, "7z": {}, "cab": {},
}

// ValidateFile performs end-to-end inspection of filename and file content.
// content is the bytes available for deep inspection: up to 1 MiB of a regular
// file, or the 512-byte header of an archive (archives are checked by the ZIP
// inspector instead of raw-byte scanning). A whitelist hit passes only the
// extension check: every other enabled check still runs.
func ValidateFile(
	filename string,
	content []byte,
	cfg CheckConfig,
	zipContentInspector func(isBlocked func(string) bool) ZipInspectResult,
) CheckResult {
	if !cfg.Enabled {
		return CheckResult{Allowed: true}
	}

	exts := ExtractExtensions(filename)

	// 1. Extension Checks
	if cfg.Mode == ModeWhitelist {
		// Whitelist Mode: File MUST have an extension and that extension MUST be in AllowedExtensions
		if len(exts) == 0 {
			return CheckResult{
				Allowed:   false,
				ReasonKey: "reason.no_extension",
				Reason:    "檔案無副檔名，白名單安全性政策拒絕上傳",
				Violation: "no_extension",
			}
		}

		primaryExt := exts[0]
		if _, allowed := cfg.AllowedExtensions[primaryExt]; !allowed {
			return CheckResult{
				Allowed:    false,
				ReasonKey:  "reason.whitelist_extension",
				ReasonArgs: map[string]string{"ext": primaryExt},
				Reason:     "副檔名 ." + primaryExt + " 不在白名單允許清單中",
				Violation:  "." + primaryExt,
			}
		}
	} else {
		// Blacklist Mode: Block if any extension layer matches BlockedExtensions
		for _, ext := range exts {
			if _, blocked := cfg.BlockedExtensions[ext]; blocked {
				return CheckResult{
					Allowed:    false,
					ReasonKey:  "reason.blacklist_extension",
					ReasonArgs: map[string]string{"ext": ext},
					Reason:     "副檔名 ." + ext + " 屬於安全性封鎖清單",
					Violation:  "." + ext,
				}
			}
		}
	}

	// 2. Deep Inspection (content sniffing, per format checkbox).
	// Content sniffing is not gated on denylist membership: a disguised file
	// must be blocked even when the admin trimmed the denylist. But an
	// honestly-named file still follows the denylist: if the admin removed
	// "exe" to allow sharing real .exe files, a real .exe is allowed, while
	// a PE renamed to .pdf is blocked. The check is content vs. name.
	// Archives are excluded here: raw ZIP bytes are not scanned, the ZIP
	// inspector (step 3) checks the entries instead.
	if cfg.EnableDeepInspection && len(content) > 0 && !IsZipArchive(content) {
		primaryExt := ""
		if len(exts) > 0 {
			primaryExt = exts[0]
		}

		// 2a. Executable binary sniffing
		if cfg.Formats.Executable {
			if isExec, execType := SniffExecutableType(content); isExec {
				if _, honest := honestExecutableExtensions[primaryExt]; !honest {
					return CheckResult{
						Allowed:    false,
						ReasonKey:  "reason.deep_executable",
						ReasonArgs: map[string]string{"detail": execType},
						Reason:     "檔案內容特徵探測為可執行二進位檔 (" + execType + ")，違反安全性原則",
						Violation:  execType,
					}
				}
			}
		}

		// 2b. Script / ClickFix signature sniffing (first 512 bytes only)
		if cfg.Formats.Script {
			if isScript, scriptType := SniffScriptType(content); isScript {
				if _, honest := honestScriptExtensions[primaryExt]; !honest {
					return CheckResult{
						Allowed:    false,
						ReasonKey:  "reason.deep_script",
						ReasonArgs: map[string]string{"detail": scriptType},
						Reason:     "檔案內容含有腳本代碼或指令特徵 (" + scriptType + ")，防範 ClickFix 威脅機制已攔截",
						Violation:  scriptType,
					}
				}
			}
		}

		// 2c. Office macro sniffing (legacy OLE files with a VBA project)
		if cfg.Formats.OfficeMacro {
			if isMacro, macroType := SniffOfficeMacroType(content); isMacro {
				if _, honest := honestMacroExtensions[primaryExt]; !honest {
					return CheckResult{
						Allowed:    false,
						ReasonKey:  "reason.deep_macro",
						ReasonArgs: map[string]string{"detail": macroType},
						Reason:     "檔案內容含有 Office 巨集 (" + macroType + ")，違反安全性原則",
						Violation:  macroType,
					}
				}
			}
		}

		// 2d. HTML page sniffing (first 512 bytes only)
		if cfg.Formats.HTML {
			if isHTML, htmlType := SniffHTMLType(content); isHTML {
				if _, honest := honestHTMLExtensions[primaryExt]; !honest {
					return CheckResult{
						Allowed:    false,
						ReasonKey:  "reason.deep_html",
						ReasonArgs: map[string]string{"detail": htmlType},
						Reason:     "檔案內容疑似 HTML 網頁 (" + htmlType + ")，違反安全性原則",
						Violation:  htmlType,
					}
				}
			}
		}

		// 2e. Non-ZIP archive sniffing (RAR/7z/CAB magic at offset 0)
		if cfg.Formats.Archive {
			if isArch, archType := SniffArchiveType(content); isArch {
				if _, honest := honestArchiveExtensions[primaryExt]; !honest {
					return CheckResult{
						Allowed:    false,
						ReasonKey:  "reason.deep_archive",
						ReasonArgs: map[string]string{"detail": archType},
						Reason:     "檔案內容為壓縮檔 (" + archType + ")，違反安全性原則",
						Violation:  archType,
					}
				}
			}
		}
	}

	// 3. ZIP Archive Inspection
	if cfg.InspectZipArchives && zipContentInspector != nil && (IsZipArchive(content) || strings.EqualFold(filepath.Ext(filename), ".zip")) {
		// The inspector takes a mode-aware predicate: in blacklist mode an
		// entry is disallowed when its extension is in the denylist; in
		// whitelist mode it is disallowed when its extension is NOT in the
		// allowlist. Passing the denylist here used to make whitelist-mode
		// inner checks a no-op (F5).
		isBlocked := func(ext string) bool {
			if cfg.Mode == ModeWhitelist {
				_, allowed := cfg.AllowedExtensions[ext]
				return !allowed
			}
			_, blocked := cfg.BlockedExtensions[ext]
			return blocked
		}
		zipResult := zipContentInspector(isBlocked)
		if zipResult.Bomb {
			return CheckResult{
				Allowed:      false,
				ReasonKey:    "reason.zip_bomb",
				Reason:       "這個壓縮檔解壓縮後的大小異常（疑似 zip bomb），已被阻擋。",
				Violation:    "zip_bomb",
				ZipBomb:      true,
				ZipBombTotal: zipResult.TotalUncompressed,
				ZipBombRatio: zipResult.Ratio,
			}
		}
		if zipResult.BudgetExhausted {
			return CheckResult{
				Allowed:            false,
				ReasonKey:          "reason.zip_budget",
				Reason:             "ZIP 壓縮檔解壓縮後超出檢查預算，無法完整驗證，基於安全考量拒絕上傳。",
				Violation:          zipResult.ViolatingFile,
				ZipBudgetExhausted: true,
			}
		}
		if zipResult.Inconsistent {
			return CheckResult{
				Allowed:         false,
				ReasonKey:       "reason.zip_inconsistent",
				Reason:          "ZIP 壓縮檔的目錄與實際內容不符，無法驗證內容，基於安全考量拒絕上傳。",
				Violation:       zipResult.ViolatingFile,
				ZipInconsistent: true,
			}
		}
		if zipResult.Blocked {
			reasonKey := "reason.zip_restricted"
			reason := "ZIP 壓縮包內含有受封鎖的危險檔案: " + zipResult.ViolatingFile
			if cfg.Mode == ModeWhitelist {
				reasonKey = "reason.zip_not_allowed"
				reason = "ZIP 壓縮包內含有不在白名單中的檔案: " + zipResult.ViolatingFile
			}
			return CheckResult{
				Allowed:    false,
				ReasonKey:  reasonKey,
				ReasonArgs: map[string]string{"file": zipResult.ViolatingFile},
				Reason:     reason,
				Violation:  zipResult.ViolatingFile,
			}
		}
	}

	return CheckResult{Allowed: true}
}
