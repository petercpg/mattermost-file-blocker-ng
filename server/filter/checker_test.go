package filter

import (
	"archive/zip"
	"bytes"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractExtensions(t *testing.T) {
	tests := []struct {
		filename string
		expected []string
	}{
		{"report.pdf", []string{"pdf"}},
		{"FILE.PDF", []string{"pdf"}},
		{"archive.tar.gz", []string{"gz", "tar.gz"}},
		{"malware.pdf.exe", []string{"exe", "pdf.exe"}},
		{"no_ext", nil},
		{"trailing_dot.", nil},
		{"evil.bat.", []string{"bat"}},
		{"script.js.", []string{"js"}},
		{"archive.ZIP.", []string{"zip"}},
		{"   spaced.doc   ", []string{"doc"}},
	}

	for _, tt := range tests {
		actual := ExtractExtensions(tt.filename)
		assert.Equal(t, tt.expected, actual, "Filename: %s", tt.filename)
	}
}

// allFormats enables every format checkbox, as an admin turning on smart
// detection with all defaults would have.
func allFormats() FormatChecks {
	return FormatChecks{
		Executable:  true,
		Script:      true,
		OfficeMacro: true,
		HTML:        true,
		Archive:     true,
	}
}

func TestValidateFile_BlacklistMode(t *testing.T) {
	cfg := CheckConfig{
		Enabled: true,
		Mode:    ModeBlacklist,
		BlockedExtensions: map[string]struct{}{
			"exe": {},
			"bat": {},
			"ps1": {},
			"sh":  {},
		},
	}

	// 1. Allowed safe files
	res := ValidateFile("invoice.pdf", nil, cfg, nil)
	assert.True(t, res.Allowed)

	res = ValidateFile("picture.png", nil, cfg, nil)
	assert.True(t, res.Allowed)

	// 2. Blocked extensions
	res = ValidateFile("setup.exe", nil, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, ".exe", res.Violation)

	res = ValidateFile("script.BAT", nil, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, ".bat", res.Violation)

	// 3. Double extension evasion attack
	res = ValidateFile("invoice.pdf.exe", nil, cfg, nil)
	assert.False(t, res.Allowed)

	res = ValidateFile("ClickFix_repair.docx.bat", nil, cfg, nil)
	assert.False(t, res.Allowed)

	// 4. HTML content renamed to .png is caught by the HTML format check,
	// not by any MIME rule (the MIME check was removed in v2).
	cfgWithHTML := cfg
	cfgWithHTML.EnableDeepInspection = true
	cfgWithHTML.Formats = FormatChecks{HTML: true}
	htmlHeader := []byte("<!DOCTYPE html><html><body>malicious script</body></html>")
	res = ValidateFile("picture.png", htmlHeader, cfgWithHTML, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.deep_html", res.ReasonKey)

	// ... but with the HTML checkbox off, the same file passes.
	cfgWithHTML.Formats = FormatChecks{}
	res = ValidateFile("picture.png", htmlHeader, cfgWithHTML, nil)
	assert.True(t, res.Allowed)
}

func TestValidateFile_WhitelistMode(t *testing.T) {
	cfg := CheckConfig{
		Enabled: true,
		Mode:    ModeWhitelist,
		AllowedExtensions: map[string]struct{}{
			"pdf": {},
			"png": {},
			"jpg": {},
		},
	}

	// Allowed
	res := ValidateFile("doc.pdf", nil, cfg, nil)
	assert.True(t, res.Allowed)

	// Rejected - not in whitelist
	res = ValidateFile("archive.zip", nil, cfg, nil)
	assert.False(t, res.Allowed)

	// Rejected - no extension
	res = ValidateFile("README", nil, cfg, nil)
	assert.False(t, res.Allowed)
}

func TestValidateFile_WhitelistDeepInspection(t *testing.T) {
	// A whitelist hit passes ONLY the extension check: every other enabled
	// check still runs. A PE renamed to .pdf is still caught by the magic
	// check in whitelist mode.
	cfg := CheckConfig{
		Enabled:              true,
		Mode:                 ModeWhitelist,
		AllowedExtensions:    map[string]struct{}{"pdf": {}, "txt": {}},
		EnableDeepInspection: true,
		Formats:              allFormats(),
	}

	peHeader := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	res := ValidateFile("report.pdf", peHeader, cfg, nil)
	assert.False(t, res.Allowed, "PE renamed to .pdf must be blocked in whitelist mode too")
	assert.Equal(t, "reason.deep_executable", res.ReasonKey)

	// A clean .pdf with whitelisted extension passes.
	res = ValidateFile("report.pdf", []byte("%PDF-1.4 fake content"), cfg, nil)
	assert.True(t, res.Allowed)
}

func TestValidateFile_FormatToggles(t *testing.T) {
	// Each format checkbox gates only its own check: unchecked, that
	// content type is not blocked, disguised or not.
	peHeader := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	scriptHeader := []byte("@echo off\npowershell -enc AAA=\n")
	rarHeader := []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}

	base := CheckConfig{
		Enabled:              true,
		Mode:                 ModeBlacklist,
		BlockedExtensions:    map[string]struct{}{},
		EnableDeepInspection: true,
	}

	// Executable checkbox off: PE renamed to .pdf passes.
	cfg := base
	cfg.Formats = FormatChecks{Script: true, OfficeMacro: true, HTML: true, Archive: true}
	res := ValidateFile("report.pdf", peHeader, cfg, nil)
	assert.True(t, res.Allowed, "PE must pass with the executable checkbox off")

	// Script checkbox off: ClickFix script passes.
	cfg = base
	cfg.Formats = FormatChecks{Executable: true, OfficeMacro: true, HTML: true, Archive: true}
	res = ValidateFile("guide.txt", scriptHeader, cfg, nil)
	assert.True(t, res.Allowed, "script must pass with the script checkbox off")

	// Archive checkbox off: RAR renamed to .txt passes.
	cfg = base
	cfg.Formats = FormatChecks{Executable: true, Script: true, OfficeMacro: true, HTML: true}
	res = ValidateFile("data.txt", rarHeader, cfg, nil)
	assert.True(t, res.Allowed, "RAR must pass with the archive checkbox off")

	// All checkboxes on: all three are blocked.
	cfg = base
	cfg.Formats = allFormats()
	res = ValidateFile("report.pdf", peHeader, cfg, nil)
	assert.False(t, res.Allowed)
	res = ValidateFile("guide.txt", scriptHeader, cfg, nil)
	assert.False(t, res.Allowed)
	res = ValidateFile("data.txt", rarHeader, cfg, nil)
	assert.False(t, res.Allowed)
}

func TestValidateFile_MacroExtension(t *testing.T) {
	// A macro-format extension is blocked by the macro checkbox alone:
	// no content is read, so the verdict holds with nil content and
	// with deep inspection off. Legacy .doc/.xls/.ppt are not macro
	// formats: they pass here and are judged by content instead.
	macroExts := []string{
		"docm", "dotm", "xlsm", "xltm", "xlam", "xlsb",
		"pptm", "potm", "ppam", "vsdm", "vssm", "vstm",
	}
	cfg := CheckConfig{
		Enabled: true,
		Mode:    ModeBlacklist,
		// Empty denylist: the block must come from the macro check,
		// not from the extension denylist.
		BlockedExtensions: map[string]struct{}{},
		Formats:           FormatChecks{OfficeMacro: true},
	}
	for _, ext := range macroExts {
		res := ValidateFile("report."+ext, nil, cfg, nil)
		assert.False(t, res.Allowed, "macro format .%s must be blocked", ext)
		assert.Equal(t, "reason.macro_extension", res.ReasonKey)
	}

	// Uppercase extension: the match is case-insensitive.
	res := ValidateFile("REPORT.DOCM", nil, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.macro_extension", res.ReasonKey)

	// Macro checkbox off: the same files pass.
	cfg.Formats = FormatChecks{}
	for _, ext := range macroExts {
		res := ValidateFile("report."+ext, nil, cfg, nil)
		assert.True(t, res.Allowed, "macro format .%s must pass with the checkbox off", ext)
	}

	// Macro-free formats pass, and legacy Office formats are judged by
	// content, not by name.
	cfg.Formats = FormatChecks{OfficeMacro: true}
	for _, name := range []string{"report.docx", "report.xlsx", "report.pptx", "report.doc", "report.xls", "report.ppt", "report.txt"} {
		res := ValidateFile(name, nil, cfg, nil)
		assert.True(t, res.Allowed, "%s must pass the macro-extension check", name)
	}

	// Whitelist mode: a channel rule that allows .docm does not save it.
	// Format checks stay global, so the macro check still blocks it.
	cfg.Mode = ModeWhitelist
	cfg.AllowedExtensions = map[string]struct{}{"docm": {}}
	res = ValidateFile("report.docm", nil, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.macro_extension", res.ReasonKey)
}

func TestValidateFile_DeepInspection(t *testing.T) {
	cfg := CheckConfig{
		Enabled:              true,
		Mode:                 ModeBlacklist,
		BlockedExtensions:    map[string]struct{}{"exe": {}, "bat": {}, "sh": {}},
		EnableDeepInspection: true,
		Formats:              allFormats(),
	}

	// 1. Disguised Windows EXE renamed as .pdf
	peHeader := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	res := ValidateFile("report.pdf", peHeader, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Contains(t, res.Reason, "Windows PE Executable")

	// 2. Disguised Linux ELF binary renamed as .txt
	elfHeader := []byte{0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00}
	res = ValidateFile("notes.txt", elfHeader, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Contains(t, res.Reason, "Linux ELF")

	// 3. Shell script with Shebang renamed as .log
	shHeader := []byte("#!/bin/bash\necho 'hello'\n")
	res = ValidateFile("debug.log", shHeader, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Contains(t, res.Reason, "Unix Script")

	// 4. ClickFix / Batch command keywords disguised as .txt
	clickFixHeader := []byte("@echo off\npowershell.exe -w hidden -enc JABzAHIAYwA=\n")
	res = ValidateFile("guide.txt", clickFixHeader, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Contains(t, res.Reason, "ClickFix")

	// 5. Genuine text file - allowed
	safeTextHeader := []byte("This is an official meeting memo from our department.\n")
	res = ValidateFile("memo.txt", safeTextHeader, cfg, nil)
	assert.True(t, res.Allowed)

	// 6. Legacy OLE document with a VBA project, renamed as .txt
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0x00}, 64)...)
	ole = append(ole, utf16LEBytes("_VBA_PROJECT")...)
	res = ValidateFile("memo.txt", ole, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.deep_macro", res.ReasonKey)

	// 7. The same OLE file without a VBA project passes.
	oleClean := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0x00}, 64)...)
	res = ValidateFile("memo.txt", oleClean, cfg, nil)
	assert.True(t, res.Allowed)
}

func TestValidateFile_ZipInspection(t *testing.T) {
	cfg := CheckConfig{
		Enabled:            true,
		Mode:               ModeBlacklist,
		BlockedExtensions:  map[string]struct{}{"bat": {}, "exe": {}},
		InspectZipArchives: true,
	}

	// Create a zip with malicious bat file inside
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	w, err := zw.Create("folder/ClickFix.bat")
	require.NoError(t, err)
	_, err = w.Write([]byte("@echo off\n"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	zipBytes := buf.Bytes()
	inspector := func(isBlocked func(string) bool) ZipInspectResult {
		reader := bytes.NewReader(zipBytes)
		return InspectZipContent(reader, int64(len(zipBytes)), isBlocked, ZipInspectConfig{Formats: allFormats()})
	}

	res := ValidateFile("archive.zip", zipBytes[:16], cfg, inspector)
	assert.False(t, res.Allowed)
	assert.Contains(t, res.Violation, "ClickFix.bat")
}

// buildZip is a test helper: it returns a ZIP archive with the given entries.
// Keys are written in sorted order, so the archive order is deterministic:
// the inspector reports the first matching entry, and a map-built archive
// would otherwise make that verdict depend on Go's random map iteration.
func buildZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(entries[name])
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func zipInspectorFor(t *testing.T, zipBytes []byte) func(isBlocked func(string) bool) ZipInspectResult {
	t.Helper()
	return func(isBlocked func(string) bool) ZipInspectResult {
		reader := bytes.NewReader(zipBytes)
		return InspectZipContent(reader, int64(len(zipBytes)), isBlocked, ZipInspectConfig{Formats: allFormats()})
	}
}

func TestValidateFile_DeepInspectionDecoupled(t *testing.T) {
	// F3: content sniffing must not depend on denylist membership. The admin
	// trimmed the denylist to nothing; disguised files are still blocked.
	cfg := CheckConfig{
		Enabled:              true,
		Mode:                 ModeBlacklist,
		BlockedExtensions:    map[string]struct{}{},
		EnableDeepInspection: true,
		Formats:              allFormats(),
	}

	peHeader := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	res := ValidateFile("report.pdf", peHeader, cfg, nil)
	assert.False(t, res.Allowed, "PE renamed to .pdf must be blocked even with an empty denylist")

	shHeader := []byte("#!/bin/bash\necho 'hello'\n")
	res = ValidateFile("notes.txt", shHeader, cfg, nil)
	assert.False(t, res.Allowed, "shebang script renamed to .txt must be blocked even with an empty denylist")

	// Honestly-named files still follow the denylist: with exe removed, a real
	// .exe is allowed (the admin chose to allow sharing it).
	res = ValidateFile("setup.exe", peHeader, cfg, nil)
	assert.True(t, res.Allowed, "real .exe with exe removed from the denylist must be allowed")

	batContent := []byte("@echo off\r\nrem internal tool\r\n")
	res = ValidateFile("fix.bat", batContent, cfg, nil)
	assert.True(t, res.Allowed, "real .bat with bat removed from the denylist must be allowed")
}

func TestValidateFile_ScriptPast512BytesIgnored(t *testing.T) {
	// v2: keywords hidden behind padding, past the 512-byte window, are NOT
	// caught. The file is treated as a text file.
	cfg := CheckConfig{
		Enabled:              true,
		Mode:                 ModeBlacklist,
		BlockedExtensions:    map[string]struct{}{},
		EnableDeepInspection: true,
		Formats:              allFormats(),
	}

	padded := append(bytes.Repeat([]byte("A"), 600), []byte("\npowershell -enc JABzAHIAYwA=\n")...)
	res := ValidateFile("guide.txt", padded, cfg, nil)
	assert.True(t, res.Allowed, "ClickFix keywords past byte 512 must not be caught in v2")
}

func TestValidateFile_UTF16Script(t *testing.T) {
	// F3: UTF-16 encoded scripts must be decoded before keyword scanning.
	cfg := CheckConfig{
		Enabled:              true,
		Mode:                 ModeBlacklist,
		BlockedExtensions:    map[string]struct{}{"txt": {}},
		EnableDeepInspection: true,
		Formats:              allFormats(),
	}

	// UTF-16LE with BOM
	le := utf16LEBytes("@echo off\r\npowershell -enc AAA=\r\n")
	res := ValidateFile("guide.txt", append([]byte{0xFF, 0xFE}, le...), cfg, nil)
	assert.False(t, res.Allowed, "UTF-16LE script with BOM must be caught")

	// UTF-16LE without BOM
	res = ValidateFile("guide.txt", le, cfg, nil)
	assert.False(t, res.Allowed, "UTF-16LE script without BOM must be caught")
}

func TestValidateFile_TrailingDot(t *testing.T) {
	// F6: "evil.bat." is really "evil.bat" once Windows strips the dot.
	cfg := CheckConfig{
		Enabled:           true,
		Mode:              ModeBlacklist,
		BlockedExtensions: map[string]struct{}{"bat": {}},
	}

	res := ValidateFile("evil.bat.", nil, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, ".bat", res.Violation)
}

func TestValidateFile_WhitelistZip(t *testing.T) {
	// F5: in whitelist mode the inner check must use the allowlist, not the
	// (possibly empty) denylist.
	cfg := CheckConfig{
		Enabled:            true,
		Mode:               ModeWhitelist,
		AllowedExtensions:  map[string]struct{}{"pdf": {}, "txt": {}, "zip": {}},
		BlockedExtensions:  map[string]struct{}{},
		InspectZipArchives: true,
	}

	// Inner file not in the allowlist -> blocked even with an empty denylist.
	zipBytes := buildZip(t, map[string][]byte{
		"payload.msi": []byte("fake msi content"),
	})
	res := ValidateFile("archive.zip", zipBytes[:16], cfg, zipInspectorFor(t, zipBytes))
	assert.False(t, res.Allowed)
	assert.Contains(t, res.Violation, "payload.msi")

	// Inner files all in the allowlist -> allowed.
	zipBytes = buildZip(t, map[string][]byte{
		"report.pdf": []byte("%PDF-1.4 fake"),
		"notes.txt":  []byte("plain notes"),
	})
	res = ValidateFile("archive.zip", zipBytes[:16], cfg, zipInspectorFor(t, zipBytes))
	assert.True(t, res.Allowed)
}

func TestValidateFile_EncryptedArchives(t *testing.T) {
	encZip := buildEncryptedZip(t, "secret.txt", []byte("hidden"))
	plainZip := buildZip(t, map[string][]byte{"notes.txt": []byte("hello")})
	encRar4 := rar4Archive(
		rar4MainHeader(t, false),
		rar4FileHeader(t, "secret.txt", true, []byte("hello")),
		rar4Block(0x7B, 0, nil, nil),
	)
	plainRar4 := rar4Archive(
		rar4MainHeader(t, false),
		rar4FileHeader(t, "notes.txt", false, []byte("hello")),
		rar4Block(0x7B, 0, nil, nil),
	)
	encRar5 := rar5Archive(
		rar5Header(1, 0, nil, nil),
		rar5Header(2, 0x0003, rar5ExtraRecord(1, []byte{0x01}), []byte{0xAA}),
		rar5Header(5, 0, nil, nil),
	)
	enc7z := buildTest7z(t, true)
	plain7z := buildTest7z(t, false)

	zipInspector := func(zipBytes []byte) func(isBlocked func(string) bool) ZipInspectResult {
		return func(isBlocked func(string) bool) ZipInspectResult {
			return InspectZipContent(bytes.NewReader(zipBytes), int64(len(zipBytes)), isBlocked, ZipInspectConfig{BlockEncrypted: true})
		}
	}
	sevenZInspector := func(z7 []byte) func(isBlocked func(string) bool) ZipInspectResult {
		return func(isBlocked func(string) bool) ZipInspectResult {
			return Inspect7zEncryption(bytes.NewReader(z7), int64(len(z7)))
		}
	}

	// Encrypted ZIP: blocked by the toggle, with its own reason key.
	cfg := CheckConfig{
		Enabled:                true,
		Mode:                   ModeBlacklist,
		BlockedExtensions:      map[string]struct{}{},
		BlockEncryptedArchives: true,
	}
	res := ValidateFile("secret.zip", encZip[:16], cfg, zipInspector(encZip))
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)
	assert.True(t, res.EncryptedArchive)

	// Toggle off: the same archive passes (no inspector, no RAR walk).
	cfgOff := cfg
	cfgOff.BlockEncryptedArchives = false
	res = ValidateFile("secret.zip", encZip[:16], cfgOff, nil)
	assert.True(t, res.Allowed)

	// Plain ZIP passes with the toggle on.
	res = ValidateFile("notes.zip", plainZip[:16], cfg, zipInspector(plainZip))
	assert.True(t, res.Allowed)

	// Encrypted RAR (v4 file flag, v5 extra record): blocked with no
	// inspector — the walk reads the content bytes directly.
	res = ValidateFile("secret.rar", encRar4, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)
	res = ValidateFile("secret.rar", encRar5, cfg, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)

	// Plain RAR passes.
	res = ValidateFile("notes.rar", plainRar4, cfg, nil)
	assert.True(t, res.Allowed)

	// Encrypted 7z: blocked; plain 7z passes.
	res = ValidateFile("secret.7z", enc7z, cfg, sevenZInspector(enc7z))
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)
	res = ValidateFile("notes.7z", plain7z, cfg, sevenZInspector(plain7z))
	assert.True(t, res.Allowed)

	// Extension interplay: the extension check runs first. A blacklisted
	// archive is rejected at step 1, whatever the toggle says; a
	// whitelisted encrypted archive is rejected by the toggle.
	blockedZip := cfg
	blockedZip.BlockedExtensions = map[string]struct{}{"zip": {}}
	res = ValidateFile("secret.zip", encZip[:16], blockedZip, zipInspector(encZip))
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.blacklist_extension", res.ReasonKey)

	blockedRar := cfg
	blockedRar.BlockedExtensions = map[string]struct{}{"rar": {}}
	res = ValidateFile("secret.rar", encRar4, blockedRar, nil)
	assert.Equal(t, "reason.blacklist_extension", res.ReasonKey)

	blocked7z := cfg
	blocked7z.BlockedExtensions = map[string]struct{}{"7z": {}}
	res = ValidateFile("secret.7z", enc7z, blocked7z, sevenZInspector(enc7z))
	assert.Equal(t, "reason.blacklist_extension", res.ReasonKey)

	whiteZip := cfg
	whiteZip.Mode = ModeWhitelist
	// txt is allowlisted too, so the inner entry passes the name check
	// and the toggle is what blocks the archive.
	whiteZip.AllowedExtensions = map[string]struct{}{"zip": {}, "txt": {}}
	res = ValidateFile("secret.zip", encZip[:16], whiteZip, zipInspector(encZip))
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)

	whiteRar := cfg
	whiteRar.Mode = ModeWhitelist
	whiteRar.AllowedExtensions = map[string]struct{}{"rar": {}}
	res = ValidateFile("secret.rar", encRar4, whiteRar, nil)
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)

	white7z := cfg
	white7z.Mode = ModeWhitelist
	white7z.AllowedExtensions = map[string]struct{}{"7z": {}}
	res = ValidateFile("secret.7z", enc7z, white7z, sevenZInspector(enc7z))
	assert.False(t, res.Allowed)
	assert.Equal(t, "reason.encrypted_archive", res.ReasonKey)
}
