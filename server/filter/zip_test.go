package filter

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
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

func TestInspectZipContent_ODFMacroEntry(t *testing.T) {
	// ODF has no docm-vs-docx split: a .odt either carries macros or it
	// does not, and only the entries inside the ZIP tell. Basic macros
	// live under Basic/, Python/JavaScript under Scripts/.
	odtBasic := buildZip(t, map[string][]byte{
		"mimetype":                   []byte("application/vnd.oasis.opendocument.text"),
		"content.xml":                []byte("<office:document-content/>"),
		"META-INF/manifest.xml":      []byte("<manifest:manifest/>"),
		"Basic/Standard/Module1.xba": []byte("<?xml version=\"1.0\"?><script:module/>"),
		"Basic/Standard/script.xlb":  []byte("<?xml version=\"1.0\"?><library:library/>"),
	})
	res := inspect(t, odtBasic, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "Module1.xba")
	assert.Contains(t, res.ViolatingFile, "Macro")

	// An ODF file with an empty macro library (only the script.xlb
	// index, no .xba module) is still blocked: fail-closed. The
	// index file itself is the violating entry.
	odtEmptyLib := buildZip(t, map[string][]byte{
		"mimetype":                  []byte("application/vnd.oasis.opendocument.text"),
		"content.xml":               []byte("<office:document-content/>"),
		"Basic/Standard/script.xlb": []byte("<?xml version=\"1.0\"?><library:library/>"),
	})
	res = inspect(t, odtEmptyLib, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "script.xlb")
	assert.Contains(t, res.ViolatingFile, "Macro")

	// Python and JavaScript macros under Scripts/ are caught the same way.
	odtPython := buildZip(t, map[string][]byte{
		"mimetype":              []byte("application/vnd.oasis.opendocument.text"),
		"content.xml":           []byte("<office:document-content/>"),
		"Scripts/python/foo.py": []byte("def macro():\n    pass\n"),
	})
	res = inspect(t, odtPython, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "foo.py")

	odtJS := buildZip(t, map[string][]byte{
		"mimetype":                  []byte("application/vnd.oasis.opendocument.text"),
		"content.xml":               []byte("<office:document-content/>"),
		"Scripts/javascript/foo.js": []byte("function macro() {}\n"),
	})
	res = inspect(t, odtJS, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "foo.js")

	// The same rule covers the other ODF types: an .ods with a Basic
	// macro is blocked too.
	odsBasic := buildZip(t, map[string][]byte{
		"mimetype":                   []byte("application/vnd.oasis.opendocument.spreadsheet"),
		"content.xml":                []byte("<office:document-content/>"),
		"Basic/Standard/Module1.xba": []byte("<?xml version=\"1.0\"?><script:module/>"),
	})
	res = inspect(t, odsBasic, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "Module1.xba")

	// Entry names are matched case-insensitively.
	odtLower := buildZip(t, map[string][]byte{
		"mimetype":                   []byte("application/vnd.oasis.opendocument.text"),
		"content.xml":                []byte("<office:document-content/>"),
		"basic/standard/module1.xba": []byte("<?xml version=\"1.0\"?><script:module/>"),
	})
	res = inspect(t, odtLower, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "module1.xba")

	// With the macro checkbox off, a macro-carrying ODT passes.
	res = inspect(t, odtBasic, denyExts(t), ZipInspectConfig{Formats: FormatChecks{}})
	assert.False(t, res.Blocked)

	// A macro-free ODT passes with the checkbox on.
	clean := buildZip(t, map[string][]byte{
		"mimetype":              []byte("application/vnd.oasis.opendocument.text"),
		"content.xml":           []byte("<office:document-content/>"),
		"META-INF/manifest.xml": []byte("<manifest:manifest/>"),
	})
	res = inspect(t, clean, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
	assert.False(t, res.Blocked)

	// A root-level file merely starting with "Basic" is not a macro:
	// only the first path segment counts.
	tricky := buildZip(t, map[string][]byte{
		"BasicText.xml": []byte("<office:document-content/>"),
		"content.xml":   []byte("<office:document-content/>"),
	})
	res = inspect(t, tricky, denyExts(t), ZipInspectConfig{Formats: FormatChecks{OfficeMacro: true}})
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

// buildManyEntryZip builds a ZIP with n empty entries named file0000.txt...
func buildManyEntryZip(t *testing.T, n int) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for i := 0; i < n; i++ {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("file%04d.txt", i), Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write(nil)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestInspectZipContent_TooManyEntries(t *testing.T) {
	// Gap 3: 1001 empty entries with a 1000 limit are rejected before any
	// entry is decompressed.
	zipBytes := buildManyEntryZip(t, 1001)
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{MaxEntries: 1000})
	assert.True(t, res.Blocked)
	assert.True(t, res.TooManyEntries)
	assert.Equal(t, 1001, res.EntryCount)
	assert.Equal(t, 1000, res.MaxEntries)
}

func TestInspectZipContent_MaxEntriesBoundary(t *testing.T) {
	// Exactly 1000 entries is allowed: empty .txt entries have nothing
	// to block.
	zipBytes := buildManyEntryZip(t, 1000)
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{MaxEntries: 1000})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_MaxEntriesUnlimited(t *testing.T) {
	// MaxEntries 0 means unlimited.
	zipBytes := buildManyEntryZip(t, 1001)
	res := inspect(t, zipBytes, denyExts(t), ZipInspectConfig{})
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_MaxEntriesNested(t *testing.T) {
	// The cap is per archive: an outer archive with 1 entry containing
	// an inner archive with 1001 entries is rejected at the inner level.
	inner := buildManyEntryZip(t, 1001)
	outer := buildZip(t, map[string][]byte{"inner.zip": inner})
	res := inspect(t, outer, denyExts(t), ZipInspectConfig{MaxEntries: 1000})
	assert.True(t, res.Blocked)
	assert.True(t, res.TooManyEntries)
}

// buildEncryptedZip builds a ZIP with one entry whose central-directory
// flag bit 0 is set (encrypted). Go's archive/zip writer preserves a
// caller-set Flags bit through CreateHeader; the round-trip assertion
// proves the fixture really carries the flag, or the test proves
// nothing about the detector.
func buildEncryptedZip(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store, Flags: 1})
	require.NoError(t, err)
	_, err = w.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	require.NoError(t, err)
	require.NotEmpty(t, zr.File)
	require.NotZero(t, zr.File[0].Flags&1, "the encrypted flag must survive the writer")
	return buf.Bytes()
}

func TestInspectZipContent_EncryptedEntry(t *testing.T) {
	enc := buildEncryptedZip(t, "secret.txt", []byte("hidden"))
	neverBlocked := func(ext string) bool { return false }

	// Toggle on: blocked, with the entry named.
	res := inspect(t, enc, neverBlocked, ZipInspectConfig{BlockEncrypted: true})
	assert.True(t, res.Encrypted)
	assert.Contains(t, res.ViolatingFile, "secret.txt")

	// Toggle off: the encrypted entry cannot be opened, so it is skipped
	// as unreadable, as before.
	res = inspect(t, enc, neverBlocked, ZipInspectConfig{})
	assert.False(t, res.Encrypted)
	assert.False(t, res.Blocked)

	// A plain ZIP passes with the toggle on.
	plain := buildZip(t, map[string][]byte{"notes.txt": []byte("hello")})
	res = inspect(t, plain, neverBlocked, ZipInspectConfig{BlockEncrypted: true})
	assert.False(t, res.Encrypted)
	assert.False(t, res.Blocked)
}

func TestInspectZipContent_EncryptedOnlyMode(t *testing.T) {
	// One blocked-name entry and one encrypted entry: in encrypted-only
	// mode (toggle on, ZIP inspection off) only the flag scan runs, so
	// the blocked name does not fire and the encrypted entry does.
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	w, err := zw.Create("evil.exe")
	require.NoError(t, err)
	_, err = w.Write([]byte{0x4D, 0x5A, 0x90, 0x00})
	require.NoError(t, err)
	w, err = zw.CreateHeader(&zip.FileHeader{Name: "secret.txt", Method: zip.Store, Flags: 1})
	require.NoError(t, err)
	_, err = w.Write([]byte("hidden"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	mixed := buf.Bytes()

	isBlocked := func(ext string) bool { return ext == "exe" }
	res := inspect(t, mixed, isBlocked, ZipInspectConfig{BlockEncrypted: true, EncryptedOnly: true})
	assert.True(t, res.Encrypted)
	assert.Contains(t, res.ViolatingFile, "secret.txt")
	assert.False(t, res.Blocked, "the entry-name check must not run in encrypted-only mode")

	// Full mode keeps the existing order: the blocked name fires first
	// (evil.exe is the first entry).
	res = inspect(t, mixed, isBlocked, ZipInspectConfig{BlockEncrypted: true})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "evil.exe")
}

func TestInspectZipContent_EncryptedNestedEntry(t *testing.T) {
	inner := buildEncryptedZip(t, "secret.txt", []byte("hidden"))
	outer := buildZip(t, map[string][]byte{"inner.zip": inner})
	neverBlocked := func(ext string) bool { return false }

	// Full mode follows the recursion: an encrypted entry inside a
	// nested archive blocks the whole upload.
	res := inspect(t, outer, neverBlocked, ZipInspectConfig{BlockEncrypted: true})
	assert.True(t, res.Encrypted)
	assert.Contains(t, res.ViolatingFile, "inner.zip!secret.txt")

	// Encrypted-only mode does not recurse: reading a nested archive
	// would mean decompressing the outer entry, and the mode does no
	// decompression at all.
	res = inspect(t, outer, neverBlocked, ZipInspectConfig{BlockEncrypted: true, EncryptedOnly: true})
	assert.False(t, res.Encrypted)
	assert.False(t, res.Blocked)
}
