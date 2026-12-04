package filter

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

var zipMagic = []byte{0x50, 0x4B, 0x03, 0x04} // PK\x03\x04

// Caps for ZIP inspection. Decompressed bytes are bounded so a hostile
// archive (zip bomb, huge nested entries) cannot exhaust memory or CPU.
const (
	// maxZipInspectDepth is how deep nested archives are followed.
	maxZipInspectDepth = 3
	// maxZipEntrySniffBytes caps the bytes read from one entry for content sniffing.
	maxZipEntrySniffBytes = 1 << 20
	// DefaultMaxFileSize is the fallback decompression budget and archive
	// size cap: Mattermost's default MaxFileSize (50 MB). The hook normally
	// supplies the server's actual MaxFileSize instead.
	DefaultMaxFileSize = 50 << 20
	// zipBombMaxTotal is the largest total uncompressed size an archive may
	// declare (summed over the central directory) before it is treated as
	// a zip bomb.
	zipBombMaxTotal = 1 << 30
	// zipBombMaxRatio is the largest whole-archive compression ratio
	// (declared uncompressed bytes / actually-read archive bytes) allowed
	// before the archive is treated as a zip bomb.
	zipBombMaxRatio = 100.0
)

// ZipInspectConfig controls one archive inspection.
type ZipInspectConfig struct {
	// Formats selects which content formats block an entry. Entry name
	// checks always run; entry content sniffing follows these checkboxes.
	Formats FormatChecks
	// Budget caps all decompressed bytes read across one archive (and its
	// nested archives). <= 0 means DefaultMaxFileSize.
	Budget int64
	// MaxEntries caps the entries one archive may declare, checked per
	// archive (nested archives are checked per level, not cumulatively).
	// <= 0 means unlimited.
	MaxEntries int
	// BlockEncrypted reports entries with the encryption flag set
	// (central-directory flag bit 0): their contents cannot be
	// inspected, so any single encrypted entry blocks the whole archive.
	BlockEncrypted bool
	// EncryptedOnly runs only the encrypted-entry scan: the central
	// directory flags and nothing else. No bomb check, no entry
	// name/content checks, no recursion into nested archives, no
	// decompression at all. Set when the encrypted-archive toggle is
	// on but ZIP inspection is off.
	EncryptedOnly bool
}

// ZipInspectResult is the outcome of one archive inspection.
type ZipInspectResult struct {
	Blocked bool
	// Bomb is set when the central directory declares a total uncompressed
	// size over zipBombMaxTotal, or a whole-archive ratio over
	// zipBombMaxRatio. TotalUncompressed and Ratio carry the numbers.
	Bomb              bool
	TotalUncompressed int64
	Ratio             float64
	// BudgetExhausted is set when the decompression budget ran out before
	// every entry could be sniffed. The whole archive is rejected; this is
	// the backstop for central directories that lie about their sizes.
	BudgetExhausted bool
	// Inconsistent is set when an entry cannot be read because the central
	// directory disagrees with the actual content: Go's zip reader enforces
	// the declared uncompressed size, so a directory that declares less
	// than the entry really holds (or more, for a truncated entry) fails
	// the read. The archive cannot be verified and is rejected.
	Inconsistent bool
	// TooManyEntries is set when the archive declares more entries than
	// the configured MaxEntries. EntryCount and MaxEntries carry the
	// numbers.
	TooManyEntries bool
	EntryCount     int
	MaxEntries     int
	// Encrypted is set when an entry carries the encryption flag
	// (central-directory flag bit 0): its contents cannot be inspected.
	// Any single encrypted entry blocks the whole archive; ViolatingFile
	// names it.
	Encrypted     bool
	ViolatingFile string
}

// IsZipArchive checks if the given content starts with the ZIP magic.
func IsZipArchive(content []byte) bool {
	return len(content) >= 4 && bytes.Equal(content[:4], zipMagic)
}

// InspectZipContent inspects a ZIP archive. isBlocked reports whether an
// extension is disallowed; the caller supplies a mode-aware predicate
// (denylist in blacklist mode, not-in-allowlist in whitelist mode).
// It runs the zip-bomb check first (central directory only, no
// decompression), then checks entry names, sniffs entry contents for the
// enabled formats, and recurses into nested archives. size must be the
// actually-read archive byte count, never an untrusted FileInfo.Size.
func InspectZipContent(r io.ReaderAt, size int64, isBlocked func(string) bool, cfg ZipInspectConfig) ZipInspectResult {
	budget := cfg.Budget
	if budget <= 0 {
		budget = DefaultMaxFileSize
	}
	b := &zipInspectBudget{remaining: budget}
	return inspectZipContent(r, size, isBlocked, cfg.Formats, cfg.MaxEntries, 0, b, cfg.BlockEncrypted, cfg.EncryptedOnly)
}

func inspectZipContent(r io.ReaderAt, size int64, isBlocked func(string) bool, formats FormatChecks, maxEntries int, depth int, budget *zipInspectBudget, blockEncrypted bool, encryptedOnly bool) ZipInspectResult {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return ZipInspectResult{}
	}

	if encryptedOnly {
		// Encrypted-only mode: the toggle is on but ZIP inspection is
		// off. Scan the central-directory flags and nothing else: no
		// bomb check, no entry name/content checks, no recursion into
		// nested archives, no decompression at all. (A nested archive's
		// entries are not scanned: reading them would mean
		// decompressing the outer entry.)
		if blockEncrypted {
			for _, f := range zr.File {
				if f.FileInfo().IsDir() {
					continue
				}
				if f.Flags&1 != 0 {
					return ZipInspectResult{Encrypted: true, ViolatingFile: f.Name}
				}
			}
		}
		return ZipInspectResult{}
	}

	// Entry-count cap: an archive with tens of thousands of (possibly
	// empty) entries passes the size/ratio bomb checks but forces
	// unbounded loop iterations. Reject before iterating entries. The
	// check is per archive: nested archives are checked again at their
	// own level when the recursion reaches them.
	if maxEntries > 0 && len(zr.File) > maxEntries {
		return ZipInspectResult{
			Blocked:        true,
			TooManyEntries: true,
			EntryCount:     len(zr.File),
			MaxEntries:     maxEntries,
		}
	}

	// Zip-bomb check: read the central directory before any decompression,
	// sum the declared uncompressed sizes, and compare against the
	// thresholds. A lying central directory is caught later by the
	// decompression budget.
	var total int64
	for _, f := range zr.File {
		total += int64(f.UncompressedSize64)
	}
	ratio := 0.0
	if size > 0 {
		ratio = float64(total) / float64(size)
	}
	if total > zipBombMaxTotal || ratio > zipBombMaxRatio {
		return ZipInspectResult{
			Blocked:           true,
			Bomb:              true,
			TotalUncompressed: total,
			Ratio:             ratio,
		}
	}

	for _, file := range zr.File {
		// Ignore directories
		if file.FileInfo().IsDir() {
			continue
		}

		name := file.Name

		// 1. Entry name: extension check (case-insensitive, multi-level).
		for _, ext := range ExtractExtensions(name) {
			if isBlocked(ext) {
				return ZipInspectResult{Blocked: true, ViolatingFile: name}
			}
		}

		// 1b. Macro entry: a vbaProject.bin inside an OOXML document, or a
		// Basic/ or Scripts/ entry inside an ODF document, means the
		// document carries macros, whatever the outer filename claims.
		// Name-based only, before any content read.
		if formats.OfficeMacro && (IsVBAProjectEntry(name) || IsODFMacroEntry(name)) {
			return ZipInspectResult{Blocked: true, ViolatingFile: name + " (Office Macro)"}
		}

		// 1c. Encrypted entry: flag bit 0 in the central directory means
		// the entry is encrypted and its contents cannot be inspected
		// (Go's zip reader cannot open it either). Any single encrypted
		// entry blocks the whole archive. Before any content read: an
		// encrypted entry must not fall through to the unreadable-entry
		// skip below.
		if blockEncrypted && file.Flags&1 != 0 {
			return ZipInspectResult{Encrypted: true, ViolatingFile: name}
		}

		// 2. Entry content: sniff for the enabled formats, and follow
		// nested archives. Bounded by depth and the decompression budget.
		if depth >= maxZipInspectDepth {
			continue
		}
		data, status := readZipEntry(file, budget)
		switch status {
		case entryBudgetExhausted:
			// The budget ran out: the whole archive is rejected, not just
			// the remaining entries left name-only.
			return ZipInspectResult{Blocked: true, BudgetExhausted: true, ViolatingFile: name}
		case entrySizeMismatch:
			// The central directory lied about this entry's size (or the
			// entry is truncated): it cannot be read at all, so the
			// archive cannot be verified.
			return ZipInspectResult{Blocked: true, Inconsistent: true, ViolatingFile: name}
		case entryUnreadable, entryEmpty:
			continue
		}
		if formats.Executable {
			if isExec, execType := SniffExecutableType(data); isExec {
				return ZipInspectResult{Blocked: true, ViolatingFile: name + " (" + execType + ")"}
			}
		}
		if formats.Script {
			if isScript, scriptType := SniffScriptType(data); isScript {
				return ZipInspectResult{Blocked: true, ViolatingFile: name + " (" + scriptType + ")"}
			}
		}
		if formats.OfficeMacro {
			if isMacro, macroType := SniffOfficeMacroType(data); isMacro {
				return ZipInspectResult{Blocked: true, ViolatingFile: name + " (" + macroType + ")"}
			}
		}
		if formats.HTML {
			if isHTML, htmlType := SniffHTMLType(data); isHTML {
				return ZipInspectResult{Blocked: true, ViolatingFile: name + " (" + htmlType + ")"}
			}
		}
		if formats.Archive {
			if isArch, archType := SniffArchiveType(data); isArch {
				return ZipInspectResult{Blocked: true, ViolatingFile: name + " (" + archType + ")"}
			}
		}
		if IsZipArchive(data) || strings.EqualFold(filepath.Ext(name), ".zip") {
			// Nested archives are bomb-checked per level, against their
			// own actually-read byte count.
			if inner := inspectZipContent(bytes.NewReader(data), int64(len(data)), isBlocked, formats, maxEntries, depth+1, budget, blockEncrypted, encryptedOnly); inner.Blocked || inner.Encrypted {
				inner.ViolatingFile = name + "!" + inner.ViolatingFile
				return inner
			}
		}
	}

	return ZipInspectResult{}
}

// zipInspectBudget tracks the remaining decompressed bytes the inspector may
// read from one archive (shared across nested levels).
type zipInspectBudget struct {
	remaining int64
}

// zipEntryReadStatus describes what readZipEntry did.
type zipEntryReadStatus int

const (
	entryOK zipEntryReadStatus = iota
	entryUnreadable
	entryEmpty
	entryBudgetExhausted
	// entrySizeMismatch is a read that failed because the entry's actual
	// content disagrees with the size the central directory declared.
	// Go's zip reader enforces the declared uncompressed size, so this is
	// how a lying central directory surfaces: the entry cannot be read.
	entrySizeMismatch
)

// readZipEntry reads up to maxZipEntrySniffBytes from one entry, charging the
// shared budget. It reports budget exhaustion and size mismatches distinctly
// from an unreadable or empty entry: both reject the whole archive, while
// an unreadable entry is skipped as before.
func readZipEntry(file *zip.File, budget *zipInspectBudget) ([]byte, zipEntryReadStatus) {
	if budget.remaining <= 0 {
		return nil, entryBudgetExhausted
	}
	rc, err := file.Open()
	if err != nil {
		return nil, entryUnreadable
	}
	defer func() { _ = rc.Close() }()

	limit := int64(maxZipEntrySniffBytes)
	if budget.remaining < limit {
		limit = budget.remaining
	}
	data, err := io.ReadAll(io.LimitReader(rc, limit))
	if err != nil {
		// The checksum reader fails a read when the bytes actually
		// delivered disagree with the declared uncompressed size:
		// ErrFormat once more bytes arrive than declared, ErrUnexpectedEOF
		// when the entry ends before the declared size. Either way the
		// central directory lied (or the entry is truncated) and the
		// archive cannot be verified.
		if errors.Is(err, zip.ErrFormat) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, entrySizeMismatch
		}
		return nil, entryUnreadable
	}
	budget.remaining -= int64(len(data))
	if len(data) == 0 {
		return nil, entryEmpty
	}
	return data, entryOK
}
