package filter

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func denyExts(t *testing.T, exts ...string) func(string) bool {
	t.Helper()
	set := map[string]struct{}{}
	for _, e := range exts {
		set[e] = struct{}{}
	}
	return func(ext string) bool {
		_, blocked := set[ext]
		return blocked
	}
}

func inspect(t *testing.T, zipBytes []byte, isBlocked func(string) bool, cfg ZipInspectConfig) ZipInspectResult {
	t.Helper()
	return InspectZipContent(bytes.NewReader(zipBytes), int64(len(zipBytes)), isBlocked, cfg)
}

func TestInspectZipContent_CaseInsensitive(t *testing.T) {
	// F2: "archive.ZIP" gate and uppercase inner extensions must be caught.
	zipBytes := buildZip(t, map[string][]byte{
		"EVIL.BAT": []byte("@echo off\n"),
	})
	res := inspect(t, zipBytes, denyExts(t, "bat"), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "EVIL.BAT")
}

func TestInspectZipContent_RenamedZip(t *testing.T) {
	// F2: a ZIP renamed to .txt must still be inspected when the hook feeds
	// it to the inspector (detection is by PK magic, not by name).
	zipBytes := buildZip(t, map[string][]byte{
		"payload.exe": []byte{0x4D, 0x5A, 0x90, 0x00},
	})
	res := inspect(t, zipBytes, denyExts(t, "exe"), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "payload.exe")
}

func TestInspectZipContent_NestedZip(t *testing.T) {
	// F2: nested archives must be followed.
	inner := buildZip(t, map[string][]byte{
		"evil.exe": []byte{0x4D, 0x5A, 0x90, 0x00},
	})
	outer := buildZip(t, map[string][]byte{
		"inner.zip": inner,
	})
	res := inspect(t, outer, denyExts(t, "exe"), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "inner.zip")
	assert.Contains(t, res.ViolatingFile, "evil.exe")
}

func TestInspectZipContent_InnerExecutableContent(t *testing.T) {
	// F2: an inner entry whose CONTENT is a PE must be blocked even when its
	// name looks harmless.
	pe := append([]byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}, bytes.Repeat([]byte{0x00}, 64)...)
	zipBytes := buildZip(t, map[string][]byte{
		"payload.txt": pe,
	})
	res := inspect(t, zipBytes, denyExts(t, "exe"), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "payload.txt")
	assert.Contains(t, res.ViolatingFile, "PE")
}

func TestInspectZipContent_InnerScriptContent(t *testing.T) {
	// F2: an inner entry whose CONTENT is a ClickFix script must be blocked.
	zipBytes := buildZip(t, map[string][]byte{
		"guide.txt": []byte("@echo off\npowershell -enc JABzAHIAYwA=\n"),
	})
	res := inspect(t, zipBytes, denyExts(t, "bat", "ps1"), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "guide.txt")
}

func TestInspectZipContent_Clean(t *testing.T) {
	zipBytes := buildZip(t, map[string][]byte{
		"report.pdf": []byte("%PDF-1.4 fake content"),
		"notes.txt":  []byte("plain meeting notes"),
	})
	res := inspect(t, zipBytes, denyExts(t, "exe", "bat"), ZipInspectConfig{Formats: allFormats()})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_NotAZip(t *testing.T) {
	res := inspect(t, []byte("not a zip at all"), denyExts(t, "exe"), ZipInspectConfig{Formats: allFormats()})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_DepthCap(t *testing.T) {
	// Nesting deeper than maxZipInspectDepth is not followed; the archive
	// itself is still checked by name at each level it reaches.
	inner := buildZip(t, map[string][]byte{
		"evil.exe": []byte{0x4D, 0x5A},
	})
	for i := 0; i < maxZipInspectDepth+2; i++ {
		inner = buildZip(t, map[string][]byte{"level.zip": inner})
	}
	// The outermost levels are followed up to the depth cap; the innermost
	// evil.exe sits deeper than the cap, so it is NOT caught. This test
	// documents the cap rather than asserting a block.
	res := inspect(t, inner, denyExts(t, "exe"), ZipInspectConfig{Formats: allFormats()})
	assert.False(t, res.Blocked, "entries deeper than maxZipInspectDepth are not inspected")

	// But a 3-level nesting (within the cap) is caught.
	inner3 := buildZip(t, map[string][]byte{
		"evil.exe": []byte{0x4D, 0x5A},
	})
	for i := 0; i < 2; i++ {
		inner3 = buildZip(t, map[string][]byte{"level.zip": inner3})
	}
	res = inspect(t, inner3, denyExts(t, "exe"), ZipInspectConfig{Formats: allFormats()})
	require.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "evil.exe")
}

func TestInspectZipContent_FormatToggles(t *testing.T) {
	// Entry content sniffing follows the format checkboxes: with every
	// checkbox off, only entry names are checked.
	zipBytes := buildZip(t, map[string][]byte{
		"payload.txt": []byte{0x4D, 0x5A, 0x90, 0x00},
		"guide.txt":   []byte("@echo off\npowershell -enc AAA=\n"),
	})
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{}})
	assert.False(t, res.Blocked, "with all format checkboxes off, entry contents must not block")

	// With only the executable checkbox on, the PE entry blocks but the
	// script entry does not.
	res = inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{Executable: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "payload.txt")
}

func TestInspectZipContent_MacroEntry(t *testing.T) {
	// A docx carrying a vbaProject.bin entry is a macro document.
	zipBytes := buildZip(t, map[string][]byte{
		"word/document.xml":   []byte("<w:document/>"),
		"word/vbaProject.bin": []byte{0xD0, 0xCF, 0x11, 0xE0},
	})
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "vbaProject.bin")

	// With the macro checkbox off, the same document passes.
	res = inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{}})
	assert.False(t, res.Blocked)

	// A macro-free docx passes with the checkbox on.
	clean := buildZip(t, map[string][]byte{
		"word/document.xml": []byte("<w:document/>"),
	})
	res = inspect(t, clean, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_HTMLEntry(t *testing.T) {
	zipBytes := buildZip(t, map[string][]byte{
		"page.txt": []byte("<!DOCTYPE html><html><body>phishing</body></html>"),
	})
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{HTML: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "page.txt")

	res = inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{}})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_ArchiveEntry(t *testing.T) {
	// A RAR stored inside a ZIP is caught by the archive format check.
	zipBytes := buildZip(t, map[string][]byte{
		"inner.dat": []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0x01},
	})
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{Archive: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "inner.dat")
	assert.Contains(t, res.ViolatingFile, "RAR")

	res = inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: FormatChecks{}})
	assert.False(t, res.Blocked)
}

// patchCentralDirSize rewrites the declared uncompressed size of every entry
// in a ZIP's central directory. The archive stays structurally valid (the
// local headers and data are untouched), so zip.NewReader still parses it
// but reports the patched sizes: this builds lying central directories.
func patchCentralDirSize(t *testing.T, zipBytes []byte, size uint32) []byte {
	t.Helper()
	patched := bytes.Clone(zipBytes)
	sig := []byte{0x50, 0x4B, 0x01, 0x02}
	for i := 0; i+46 <= len(patched); i++ {
		if bytes.Equal(patched[i:i+4], sig) {
			// Uncompressed size is a 4-byte little-endian field at
			// offset 24 of the central directory file header.
			binary.LittleEndian.PutUint32(patched[i+24:i+28], size)
		}
	}
	return patched
}

func TestInspectZipContent_ZipBombTotal(t *testing.T) {
	// The central directory declares 2 GB of uncompressed data in a tiny
	// archive: over the 1 GB threshold, blocked before any decompression.
	zipBytes := buildZip(t, map[string][]byte{
		"data.bin": []byte("tiny"),
	})
	bomb := patchCentralDirSize(t, zipBytes, 2<<30)
	res := inspect(t, bomb, denyExts(t), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.True(t, res.Bomb)
	assert.Greater(t, res.TotalUncompressed, int64(1<<30))
	assert.Greater(t, res.Ratio, 100.0)
}

func TestInspectZipContent_ZipBombRatio(t *testing.T) {
	// Declared total is under 1 GB (200 MB) but the archive itself is ~1 KB,
	// so the ratio is far over 100:1: blocked by the ratio rule alone.
	zipBytes := buildZip(t, map[string][]byte{
		"data.bin": []byte("tiny"),
	})
	bomb := patchCentralDirSize(t, zipBytes, 200<<20)
	res := inspect(t, bomb, denyExts(t), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.True(t, res.Bomb)
	assert.Less(t, res.TotalUncompressed, int64(1<<30))
	assert.Greater(t, res.Ratio, 100.0)
}

// zipEntry is one entry of an ordered test archive. buildZip takes a map
// (random entry order); the budget tests need a deterministic order, so they
// use buildZipOrdered instead.
type zipEntry struct {
	name    string
	content []byte
}

func buildZipOrdered(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		require.NoError(t, err)
		_, err = w.Write(e.content)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestInspectZipContent_LyingCentralDirectory(t *testing.T) {
	// The central directory lies: it declares 10 bytes per entry, but the
	// entries really hold 3 KB each. The bomb check passes on the declared
	// numbers, and the budget never gets a chance to run: Go's zip reader
	// enforces the declared uncompressed size, so reading an entry whose
	// real content is larger fails. The archive is rejected as
	// inconsistent instead of passing unverified.
	zipBytes := buildZipOrdered(t, []zipEntry{
		{"a.txt", bytes.Repeat([]byte("A"), 3000)},
		{"b.txt", bytes.Repeat([]byte("B"), 3000)},
	})
	lying := patchCentralDirSize(t, zipBytes, 10)
	res := inspect(t, lying, denyExts(t), ZipInspectConfig{Formats: allFormats(), Budget: 1024})
	assert.True(t, res.Blocked)
	assert.False(t, res.Bomb, "the declared total is tiny, so the bomb check must not fire")
	assert.True(t, res.Inconsistent, "a lying central directory must reject the archive")
	assert.Contains(t, res.ViolatingFile, "a.txt")
}

func TestInspectZipContent_BudgetExhausted(t *testing.T) {
	// Honest declarations, but the entries decompress to more than the
	// budget: the whole archive is rejected once the budget runs out.
	zipBytes := buildZipOrdered(t, []zipEntry{
		{"a.txt", bytes.Repeat([]byte("A"), 2048)},
		{"b.txt", bytes.Repeat([]byte("B"), 2048)},
		{"c.txt", bytes.Repeat([]byte("C"), 2048)},
	})
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: allFormats(), Budget: 2048})
	assert.True(t, res.Blocked)
	assert.False(t, res.Bomb)
	assert.True(t, res.BudgetExhausted)
	assert.Contains(t, res.ViolatingFile, "b.txt")

	// The same archive passes with a budget that covers it.
	res = inspect(t, zipBytes, denyExts(t), ZipInspectConfig{Formats: allFormats(), Budget: 1 << 20})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_NestedBomb(t *testing.T) {
	// A bomb nested inside an otherwise clean archive is checked per level.
	inner := buildZip(t, map[string][]byte{
		"data.bin": []byte("tiny"),
	})
	innerBomb := patchCentralDirSize(t, inner, 2<<30)
	outer := buildZip(t, map[string][]byte{
		"inner.zip": innerBomb,
	})
	res := inspect(t, outer, denyExts(t), ZipInspectConfig{Formats: allFormats()})
	assert.True(t, res.Blocked)
	assert.True(t, res.Bomb, "nested bombs are checked per level")
	assert.Contains(t, res.ViolatingFile, "inner.zip")
}
