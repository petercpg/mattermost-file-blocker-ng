package filter

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
)

// utf16LEBytes encodes a string as UTF-16LE without a BOM.
func utf16LEBytes(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := new(bytes.Buffer)
	for _, v := range u16 {
		_ = binary.Write(buf, binary.LittleEndian, v)
	}
	return buf.Bytes()
}

// utf16BEBytes encodes a string as UTF-16BE without a BOM.
func utf16BEBytes(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := new(bytes.Buffer)
	for _, v := range u16 {
		_ = binary.Write(buf, binary.BigEndian, v)
	}
	return buf.Bytes()
}

func TestSniffExecutableType(t *testing.T) {
	isExec, execType := SniffExecutableType([]byte{0x4D, 0x5A, 0x90, 0x00})
	assert.True(t, isExec)
	assert.Contains(t, execType, "PE")

	isExec, execType = SniffExecutableType([]byte{0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00})
	assert.True(t, isExec)
	assert.Contains(t, execType, "ELF")

	isExec, _ = SniffExecutableType([]byte("This is a plain text file, nothing executable here."))
	assert.False(t, isExec)

	// A PE magic past the start is not an executable: MZ must be at offset 0.
	isExec, _ = SniffExecutableType(append([]byte("padding"), 0x4D, 0x5A))
	assert.False(t, isExec)
}

func TestSniffScriptType_UTF16(t *testing.T) {
	// UTF-16LE with BOM
	content := append([]byte{0xFF, 0xFE}, utf16LEBytes("@echo off\r\npowershell -enc AAA=\r\n")...)
	isScript, scriptType := SniffScriptType(content)
	assert.True(t, isScript)
	assert.Contains(t, scriptType, "@echo off")

	// UTF-16LE without BOM (heuristic detection)
	isScript, _ = SniffScriptType(utf16LEBytes("@echo off\r\ncertutil -decode x\r\n"))
	assert.True(t, isScript)

	// UTF-16BE with BOM
	content = append([]byte{0xFE, 0xFF}, utf16BEBytes("#!/bin/bash\necho hi\n")...)
	isScript, scriptType = SniffScriptType(content)
	assert.True(t, isScript)
	assert.Contains(t, scriptType, "Unix Script")

	// UTF-16LE shebang without BOM
	isScript, _ = SniffScriptType(utf16LEBytes("#!/usr/bin/env python3\nprint(1)\n"))
	assert.True(t, isScript)
}

func TestSniffScriptType_BinaryNotMisread(t *testing.T) {
	// Binary content (PE header + binary payload) must not be decoded as
	// UTF-16 and must not match script keywords.
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF}
	pe = append(pe, bytes.Repeat([]byte{0x00, 0x01, 0x02, 0x03}, 64)...)
	isScript, _ := SniffScriptType(pe)
	assert.False(t, isScript)

	// Plain text without keywords stays clean.
	isScript, _ = SniffScriptType([]byte("Meeting notes: the quarterly review is on Friday.\n"))
	assert.False(t, isScript)
}

func TestSniffScriptType_KeywordPast512Bytes(t *testing.T) {
	// v2: only the first 512 bytes are scanned. A keyword past byte 512 is
	// NOT caught; the file is treated as a text file.
	padded := append(bytes.Repeat([]byte("A"), 600), []byte("\ninvoke-webrequest http://example.invalid/x\n")...)
	isScript, _ := SniffScriptType(padded)
	assert.False(t, isScript)

	// The same keyword inside the window is still caught.
	inside := append([]byte("notes\n"), []byte("invoke-webrequest http://example.invalid/x\n")...)
	isScript, scriptType := SniffScriptType(inside)
	assert.True(t, isScript)
	assert.Contains(t, scriptType, "invoke-webrequest")
}

func TestSniffHTMLType(t *testing.T) {
	isHTML, _ := SniffHTMLType([]byte("<!DOCTYPE html><html><body>phishing</body></html>"))
	assert.True(t, isHTML)

	isHTML, htmlType := SniffHTMLType([]byte("<HTML><HEAD><TITLE>x</TITLE></HEAD></HTML>"))
	assert.True(t, isHTML)
	assert.Contains(t, htmlType, "<html")

	isHTML, _ = SniffHTMLType([]byte("click here <script>alert(1)</script>"))
	assert.True(t, isHTML)

	// Plain text without markers stays clean.
	isHTML, _ = SniffHTMLType([]byte("Meeting notes: the quarterly review is on Friday.\n"))
	assert.False(t, isHTML)

	// A marker past the 512-byte window is not caught.
	padded := append(bytes.Repeat([]byte("A"), 600), []byte("<script>alert(1)</script>")...)
	isHTML, _ = SniffHTMLType(padded)
	assert.False(t, isHTML)
}

func TestSniffArchiveType(t *testing.T) {
	// RAR 4 and 5 share the "Rar!\x1a\x07" prefix.
	isArch, archType := SniffArchiveType([]byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00})
	assert.True(t, isArch)
	assert.Contains(t, archType, "RAR")

	isArch, archType = SniffArchiveType([]byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00})
	assert.True(t, isArch)
	assert.Contains(t, archType, "RAR")

	isArch, archType = SniffArchiveType([]byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04})
	assert.True(t, isArch)
	assert.Contains(t, archType, "7z")

	isArch, archType = SniffArchiveType([]byte{0x4D, 0x53, 0x43, 0x46, 0x00, 0x00, 0x00, 0x00})
	assert.True(t, isArch)
	assert.Contains(t, archType, "CAB")

	// ZIP is deliberately not an archive here: it goes through the ZIP
	// inspector instead.
	isArch, _ = SniffArchiveType([]byte{0x50, 0x4B, 0x03, 0x04})
	assert.False(t, isArch)

	isArch, _ = SniffArchiveType([]byte("plain text, nothing archived here"))
	assert.False(t, isArch)
}

func TestSniffOfficeMacroType(t *testing.T) {
	// A legacy OLE file carrying a _VBA_PROJECT stream.
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0x00}, 64)...)
	ole = append(ole, utf16LEBytes("_VBA_PROJECT")...)
	isMacro, macroType := SniffOfficeMacroType(ole)
	assert.True(t, isMacro)
	assert.Contains(t, macroType, "VBA")

	// The same OLE file without a VBA project stream stays clean: the
	// magic alone must not block macro-free legacy documents.
	oleClean := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0x00}, 64)...)
	isMacro, _ = SniffOfficeMacroType(oleClean)
	assert.False(t, isMacro)

	// The VBA project name as plain ASCII text in a non-OLE file is not a
	// macro: the OLE magic at offset 0 is required.
	isMacro, _ = SniffOfficeMacroType([]byte("notes about _VBA_PROJECT in a tutorial"))
	assert.False(t, isMacro)
}

func TestIsVBAProjectEntry(t *testing.T) {
	assert.True(t, IsVBAProjectEntry("word/vbaProject.bin"))
	assert.True(t, IsVBAProjectEntry("xl/VBAPROJECT.BIN"))
	assert.True(t, IsVBAProjectEntry("vbaProject.bin"))
	assert.False(t, IsVBAProjectEntry("word/document.xml"))
	assert.False(t, IsVBAProjectEntry("vbaProject.bin.bak"))
}
