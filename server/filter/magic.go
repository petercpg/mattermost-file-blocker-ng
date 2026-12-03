package filter

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// Known Magic Number Signatures
var (
	magicPE    = []byte{0x4D, 0x5A}             // MZ (DOS/PE executable, DLL, EXE)
	magicELF   = []byte{0x7F, 0x45, 0x4C, 0x46} // \x7fELF (Linux executable)
	magicMachO = [][]byte{
		{0xFE, 0xED, 0xFA, 0xCE}, // Mach-O 32-bit
		{0xFE, 0xED, 0xFA, 0xCF}, // Mach-O 64-bit
		{0xCE, 0xFA, 0xED, 0xFE}, // Mach-O 32-bit reverse
		{0xCF, 0xFA, 0xED, 0xFE}, // Mach-O 64-bit reverse
		{0xCA, 0xFE, 0xBA, 0xBE}, // Mach-O Universal Binary / Java Class
	}
	magicLNK = []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00} // Windows Shell Link (.lnk)
	magicOLE = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1} // OLE Compound File (legacy .doc/.xls/.ppt)
	magicRAR = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}             // "Rar!\x1a\x07" (RAR 4 and 5)
	magic7z  = []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}             // 7z archive
	magicCAB = []byte{0x4D, 0x53, 0x43, 0x46}                         // "MSCF" (Microsoft Cabinet)
)

// scriptScanWindow is how many bytes of a file the script keyword scan
// looks at. Keywords past this window are not caught: the file is treated
// as a text file and its content is the user's responsibility. This matches
// Go's http.DetectContentType convention.
const scriptScanWindow = 512

// vbaProjectNameUTF16LE is the UTF-16LE encoding of the VBA project stream
// name as stored in an OLE compound file's directory. The directory entry
// name is always UTF-16LE, so a raw byte search for this pattern finds a
// VBA project stream without parsing the OLE FAT/directory chains.
var vbaProjectNameUTF16LE = utf16LEString("_VBA_PROJECT")

func utf16LEString(s string) []byte {
	b := make([]byte, 0, len(s)*2)
	for _, r := range s {
		b = append(b, byte(r), 0)
	}
	return b
}

// ClickFix / Script suspicious keywords in script header
var suspiciousScriptKeywords = []string{
	"@echo off",
	"echo off",
	"powershell",
	"cmd.exe",
	"certutil",
	"invoke-webrequest",
	"downloadstring",
	"mshta",
	"cscript",
	"wscript",
	"start /min",
	"reg add",
}

// SniffExecutableType checks if the given content matches executable formats (PE, ELF, Mach-O, LNK).
// Only the first bytes matter: a real executable has its magic at offset 0.
func SniffExecutableType(content []byte) (isExecutable bool, detectedType string) {
	if len(content) >= 2 && bytes.Equal(content[:2], magicPE) {
		return true, "Windows PE Executable (MZ)"
	}
	if len(content) >= 4 && bytes.Equal(content[:4], magicELF) {
		return true, "Linux ELF Executable"
	}
	for _, m := range magicMachO {
		if len(content) >= len(m) && bytes.Equal(content[:len(m)], m) {
			return true, "Mach-O / Java Class Binary"
		}
	}
	if len(content) >= len(magicLNK) && bytes.Equal(content[:len(magicLNK)], magicLNK) {
		return true, "Windows Shortcut (LNK)"
	}
	return false, ""
}

// SniffScriptType checks if the content contains a shebang or common ClickFix/Batch script signatures.
// Only the first 512 bytes are scanned: keywords hidden behind padding
// past that window are not caught, and the file is treated as a text file.
// UTF-16 encoded scripts are decoded first, so keywords cannot hide behind NUL bytes.
func SniffScriptType(content []byte) (isScript bool, detectedType string) {
	if len(content) > scriptScanWindow {
		content = content[:scriptScanWindow]
	}
	text := decodeScriptText(content)
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false, ""
	}

	// 1. Unix Shebang check (e.g. #!/bin/bash, #!/bin/sh, #!/usr/bin/env)
	if strings.HasPrefix(trimmed, "#!") {
		line := trimmed
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		return true, "Unix Script (" + strings.TrimSpace(line) + ")"
	}

	// 2. Windows Batch & ClickFix command inspection (case-insensitive)
	lower := strings.ToLower(trimmed)
	for _, kw := range suspiciousScriptKeywords {
		if strings.Contains(lower, kw) {
			return true, "Suspicious Script / Command Signature (" + kw + ")"
		}
	}

	return false, ""
}

// decodeScriptText decodes UTF-16LE/BE content to UTF-8; anything else is
// returned as-is. A BOM decides the byte order; without one, the content is
// treated as UTF-16 only when it is overwhelmingly printable ASCII on one
// side of each byte pair with NULs on the other, so binary files are left alone.
func decodeScriptText(content []byte) string {
	if len(content) >= 2 {
		if content[0] == 0xFF && content[1] == 0xFE {
			return decodeUTF16(content[2:], binary.LittleEndian)
		}
		if content[0] == 0xFE && content[1] == 0xFF {
			return decodeUTF16(content[2:], binary.BigEndian)
		}
	}
	if looksUTF16LE(content) {
		return decodeUTF16(content, binary.LittleEndian)
	}
	if looksUTF16BE(content) {
		return decodeUTF16(content, binary.BigEndian)
	}
	return string(content)
}

func decodeUTF16(b []byte, order binary.ByteOrder) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = order.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u16))
}

// looksUTF16LE reports whether the sample reads as UTF-16LE text: ASCII
// characters at even offsets, NULs at odd offsets.
func looksUTF16LE(content []byte) bool {
	return looksUTF16(content, true)
}

// looksUTF16BE reports whether the sample reads as UTF-16BE text: NULs at
// even offsets, ASCII characters at odd offsets.
func looksUTF16BE(content []byte) bool {
	return looksUTF16(content, false)
}

func looksUTF16(content []byte, littleEndian bool) bool {
	const sample = 512
	n := len(content)
	if n > sample {
		n = sample
	}
	if n < 8 {
		return false
	}
	n -= n % 2
	ascii, other := 0, 0
	for i := 0; i < n; i += 2 {
		textByte, nulByte := content[i], content[i+1]
		if !littleEndian {
			textByte, nulByte = nulByte, textByte
		}
		if nulByte == 0 && isPrintableASCII(textByte) {
			ascii++
		} else {
			other++
		}
	}
	pairs := n / 2
	return pairs >= 4 && ascii >= pairs*9/10 && other == 0
}

func isPrintableASCII(b byte) bool {
	return (b >= 0x20 && b <= 0x7E) || b == '\n' || b == '\r' || b == '\t'
}

// SniffHTMLType checks if the content looks like an HTML page: one of the
// <html>, <!DOCTYPE html> or <script> markers within the first 512 bytes.
// A renamed HTML phishing page is caught this way; plain text that merely
// mentions a tag in the first 512 bytes is a known false positive.
func SniffHTMLType(content []byte) (isHTML bool, detectedType string) {
	if len(content) > scriptScanWindow {
		content = content[:scriptScanWindow]
	}
	lower := strings.ToLower(decodeScriptText(content))
	for _, marker := range []string{"<html", "<!doctype html", "<script"} {
		if strings.Contains(lower, marker) {
			return true, "HTML Page (" + marker + ")"
		}
	}
	return false, ""
}

// SniffArchiveType checks if the content is a non-ZIP archive (RAR, 7z,
// CAB) by its magic at offset 0. ZIP is deliberately not included here: ZIP
// files go through the ZIP inspector instead of this check.
func SniffArchiveType(content []byte) (isArchive bool, detectedType string) {
	if len(content) >= len(magicRAR) && bytes.Equal(content[:len(magicRAR)], magicRAR) {
		return true, "RAR Archive"
	}
	if len(content) >= len(magic7z) && bytes.Equal(content[:len(magic7z)], magic7z) {
		return true, "7z Archive"
	}
	if len(content) >= len(magicCAB) && bytes.Equal(content[:len(magicCAB)], magicCAB) {
		return true, "CAB Archive"
	}
	return false, ""
}

// SniffOfficeMacroType checks if the content is a legacy OLE Office file
// (.doc/.xls/.ppt) containing a VBA project. The OLE magic must be at
// offset 0, and the _VBA_PROJECT stream name must appear (as UTF-16LE, the
// way OLE directory entries store it) somewhere in the available content.
//
// This is a best-effort check, not a full OLE parse: the directory entries
// are not walked, so a VBA stream whose name lands past the bytes available
// for inspection (the first 1 MiB of the file) is missed. Requiring the
// stream name, rather than the OLE magic alone, keeps macro-free legacy
// documents from being blocked.
func SniffOfficeMacroType(content []byte) (isMacro bool, detectedType string) {
	if len(content) < len(magicOLE) || !bytes.Equal(content[:len(magicOLE)], magicOLE) {
		return false, ""
	}
	if bytes.Contains(content, vbaProjectNameUTF16LE) {
		return true, "Office Macro (VBA Project)"
	}
	return false, ""
}

// IsVBAProjectEntry reports whether a ZIP entry is the VBA project of an
// OOXML document (docx/xlsx/pptm...): a file carrying macros, whatever the
// outer filename claims.
func IsVBAProjectEntry(name string) bool {
	return strings.EqualFold(filepath.Base(name), "vbaProject.bin")
}

// IsODFMacroEntry reports whether a ZIP entry is an ODF macro: LibreOffice
// Basic lives under Basic/ (e.g. Basic/Standard/Module1.xba) and Python /
// JavaScript macros under Scripts/ (e.g. Scripts/python/foo.py). Only the
// first path segment is checked, so a root-level file merely named
// "BasicText.xml" does not match. ZIP entry names always use '/', so the
// split is on '/' and never on the OS separator.
//
// An ODF file with an empty macro library (only the script.xlb /
// dialog.xlb index files, no .xba) still matches: fail-closed, same as
// treating a docx carrying a vbaProject.bin as a macro document.
func IsODFMacroEntry(name string) bool {
	parts := strings.Split(name, "/")
	if len(parts) < 2 {
		return false
	}
	return strings.EqualFold(parts[0], "Basic") || strings.EqualFold(parts[0], "Scripts")
}
