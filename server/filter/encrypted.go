package filter

import (
	"bytes"
	"encoding/binary"
	"io"
)

// Encrypted-archive detection (RAR and 7z). ZIP encryption is a flag bit
// in the central directory and is checked by the ZIP inspector instead.
//
// The toggle that gates these checks (BlockEncryptedArchives) is
// independent: it needs no other check enabled. A file whose encryption
// cannot be determined from the bytes available is left alone by this
// check (other checks still run): the detectors report (false, false)
// when the walk runs out of bytes, rather than failing closed.

var (
	rar4Signature = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}       // "Rar!\x1a\x07\x00"
	rar5Signature = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00} // "Rar!\x1a\x07\x01\x00"
	sevenZMagic   = []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}             // 7z archive
)

// IsRarArchive reports whether content starts with a RAR signature
// (version 4 or 5). The signature must sit at offset 0: a
// self-extracting archive, whose stub precedes the signature, is not
// detected, the same limitation as SniffArchiveType.
func IsRarArchive(content []byte) bool {
	if len(content) < len(magicRAR)+1 || !bytes.Equal(content[:len(magicRAR)], magicRAR) {
		return false
	}
	return content[len(magicRAR)] == 0x00 || content[len(magicRAR)] == 0x01
}

// Is7zArchive reports whether content starts with the 7z signature.
func Is7zArchive(content []byte) bool {
	return len(content) >= len(magic7z) && bytes.Equal(content[:len(magic7z)], magic7z)
}

// SniffEncryptedRAR walks the RAR block headers at the start of content
// and reports whether any file in the archive is encrypted. The second
// return is false (inconclusive) when the walk runs out of bytes before
// a verdict: the caller must not block on that.
//
// RAR 4: a file header (type 0x74) with flag 0x0004 (LHD_PASSWORD) means
// the file is encrypted; a main header (type 0x73) with flag 0x0080
// (MHD_PASSWORD) means the block headers themselves are encrypted, so
// every file in the archive is encrypted. A walk that reaches the
// end-of-archive block (type 0x7B) without seeing either flag is a
// conclusive clean verdict; RAR 3.x and later always write that block.
//
// RAR 5: per-file encryption is an extra record of type 01 (File
// encryption) in the file header's extra area; an archive-encryption
// header (type 4) straight after the signature means the headers are
// encrypted. There is no encryption flag in RAR 5 file-header flags.
// The end-of-archive header (type 5) ends a conclusive clean walk.
func SniffEncryptedRAR(content []byte) (encrypted bool, conclusive bool) {
	if !IsRarArchive(content) {
		return false, false
	}
	if content[len(magicRAR)] == 0x00 {
		return sniffEncryptedRAR4(content)
	}
	return sniffEncryptedRAR5(content)
}

const (
	rar4BlockMain = 0x73 // archive header
	rar4BlockFile = 0x74 // file header
	rar4BlockEnd  = 0x7B // end of archive

	rar4MainEncrypted = 0x0080 // MHD_PASSWORD: block headers are encrypted
	rar4FileEncrypted = 0x0004 // LHD_PASSWORD: file is encrypted
)

func sniffEncryptedRAR4(content []byte) (bool, bool) {
	// Every block starts with the same 7-byte header: HEAD_CRC (2),
	// HEAD_TYPE (1), HEAD_FLAGS (2, LE), HEAD_SIZE (2, LE, including
	// these 7 bytes). With flag 0x8000 an ADD_SIZE (4, LE) follows the
	// header and the block is HEAD_SIZE + ADD_SIZE bytes. The 7-byte
	// signature is itself the marker block, so the walk starts at 7.
	pos := len(rar4Signature)
	for {
		if len(content)-pos < 7 {
			// A header straddles the end of the bytes available, or
			// the archive simply ends without an end block: more
			// headers may follow, so a clean verdict is not possible.
			return false, false
		}
		blockType := content[pos+2]
		flags := binary.LittleEndian.Uint16(content[pos+3 : pos+5])
		headSize := int(binary.LittleEndian.Uint16(content[pos+5 : pos+7]))
		if headSize < 7 {
			return false, false // malformed header
		}
		blockSize := headSize
		if flags&0x8000 != 0 {
			// ADD_SIZE sits at offset 7, right after the block
			// header; in a file header this field is PACK_SIZE.
			if len(content)-pos < 11 {
				return false, false
			}
			blockSize += int(binary.LittleEndian.Uint32(content[pos+7 : pos+11]))
		}
		switch blockType {
		case rar4BlockMain:
			if flags&rar4MainEncrypted != 0 {
				return true, true
			}
		case rar4BlockFile:
			if flags&rar4FileEncrypted != 0 {
				return true, true
			}
		case rar4BlockEnd:
			return false, true
		}
		if pos+blockSize > len(content) {
			// The block (usually a file's data) runs past the bytes
			// available: headers after it cannot be seen.
			return false, false
		}
		pos += blockSize
	}
}

const (
	rar5HeaderMain       = 1
	rar5HeaderFile       = 2
	rar5HeaderService    = 3
	rar5HeaderEncryption = 4 // archive encryption: headers are encrypted
	rar5HeaderEnd        = 5

	rar5ExtraEncryption = 1 // File encryption extra record
)

// readRAR5Vint reads a RAR 5 variable-length integer: the low 7 bits of
// each byte, least significant group first, with the high bit set when
// another byte follows (at most 10 bytes).
func readRAR5Vint(b []byte) (uint64, int, bool) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7F) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1, true
		}
	}
	return 0, 0, false
}

func rar5VintAt(b []byte, off int) (uint64, int, bool) {
	if off < 0 || off >= len(b) {
		return 0, 0, false
	}
	return readRAR5Vint(b[off:])
}

func sniffEncryptedRAR5(content []byte) (bool, bool) {
	// Every header: CRC32 (4) | header size (vint, from the type field
	// to the end of the extra area) | type (vint) | flags (vint) |
	// extra area size (vint, only if flag 0x0001) | data size (vint,
	// only if flag 0x0002) | type fields | extra area | data area.
	pos := len(rar5Signature)
	for {
		if len(content)-pos < 4 {
			return false, false
		}
		headerSize, sizeVintLen, ok := rar5VintAt(content, pos+4)
		if !ok || headerSize > uint64(len(content)) {
			return false, false
		}
		p := pos + 4 + sizeVintLen
		headerType, n, ok := rar5VintAt(content, p)
		if !ok {
			return false, false
		}
		p += n
		headerFlags, n, ok := rar5VintAt(content, p)
		if !ok {
			return false, false
		}
		p += n
		var extraSize, dataSize uint64
		if headerFlags&0x0001 != 0 {
			extraSize, n, ok = rar5VintAt(content, p)
			if !ok {
				return false, false
			}
			p += n
		}
		if headerFlags&0x0002 != 0 {
			dataSize, _, ok = rar5VintAt(content, p)
			if !ok {
				return false, false
			}
		}
		// The extra area sits at the end of the header.
		headerEnd := pos + 4 + sizeVintLen + int(headerSize)
		if headerEnd > len(content) || extraSize > headerSize {
			return false, false
		}
		extraStart := headerEnd - int(extraSize)
		switch headerType {
		case rar5HeaderEncryption:
			return true, true
		case rar5HeaderFile, rar5HeaderService:
			if extraSize > 0 {
				encrypted, conclusive := rar5ExtraHasEncryption(content, extraStart, headerEnd)
				if encrypted {
					return true, true
				}
				if !conclusive {
					return false, false
				}
			}
		case rar5HeaderEnd:
			return false, true
		}
		// Skip the data area. It usually runs past the bytes
		// available (a file's data), which ends the walk inconclusive:
		// headers after it cannot be seen.
		if dataSize > uint64(len(content)-headerEnd) {
			return false, false
		}
		pos = headerEnd + int(dataSize)
	}
}

// rar5ExtraHasEncryption walks the extra records in [start, end) for a
// File encryption record (type 01). Each record is a size vint (counted
// from the type field to the end of the record), a type vint, then data.
func rar5ExtraHasEncryption(content []byte, start, end int) (encrypted bool, conclusive bool) {
	p := start
	for p < end {
		recSize, n, ok := rar5VintAt(content, p)
		if !ok {
			return false, false
		}
		recType, typeLen, ok := rar5VintAt(content, p+n)
		if !ok {
			return false, false
		}
		if recType == rar5ExtraEncryption {
			return true, true
		}
		if recSize < uint64(typeLen) || recSize > uint64(end-p-n) {
			return false, false // malformed record, or past the area
		}
		next := p + n + int(recSize)
		if next <= p {
			return false, false // no progress: malformed
		}
		p = next
	}
	return false, true
}

const (
	// sevenZSignatureHeaderSize is the 32-byte header at offset 0:
	// magic (6) | version (2) | StartHeaderCRC (4) |
	// NextHeaderOffset (8, LE, from byte 32) | NextHeaderSize (8, LE) |
	// NextHeaderCRC (4).
	sevenZSignatureHeaderSize = 32
	// max7zHeaderScanBytes caps the tail header read: a header larger
	// than this is not scanned (inconclusive, not blocked).
	max7zHeaderScanBytes = 1 << 20
)

// sevenZAESMethod is the AES-256 coder ID. In a coder record it is
// prefixed by its length byte (04), so the marker scanned for is
// 04 06 F1 07 01. In 7z, encryption is always via the AES coder: there
// is no per-file encryption flag. The marker appears in the outer
// header's UnpackInfo whether file data is encrypted or the inner
// (encoded) header is, so a full header parse is not needed to answer
// "is anything here encrypted".
var sevenZAESMethod = []byte{0x04, 0x06, 0xF1, 0x07, 0x01}

// Inspect7zEncryption reports whether a 7z archive's header carries the
// AES encryption marker. The header sits at the end of the file, so only
// the 32-byte signature header and the tail header are read, through r.
// A header that cannot be parsed is inconclusive: the result is empty,
// not blocked. The result only ever sets Encrypted: the caller maps it
// to the rejection.
func Inspect7zEncryption(r io.ReaderAt, size int64) ZipInspectResult {
	if r == nil || size < sevenZSignatureHeaderSize {
		return ZipInspectResult{}
	}
	sig := make([]byte, sevenZSignatureHeaderSize)
	if _, err := r.ReadAt(sig, 0); err != nil {
		return ZipInspectResult{}
	}
	if !bytes.Equal(sig[:len(sevenZMagic)], sevenZMagic) {
		return ZipInspectResult{}
	}
	nextOff := int64(binary.LittleEndian.Uint64(sig[12:20]))
	nextSize := int64(binary.LittleEndian.Uint64(sig[20:28]))
	if nextOff < 0 || nextSize <= 0 || nextSize > max7zHeaderScanBytes {
		return ZipInspectResult{}
	}
	headerStart := int64(sevenZSignatureHeaderSize) + nextOff
	if headerStart < 0 || headerStart+nextSize > size {
		return ZipInspectResult{}
	}
	header := make([]byte, nextSize)
	if _, err := r.ReadAt(header, headerStart); err != nil {
		return ZipInspectResult{}
	}
	if bytes.Contains(header, sevenZAESMethod) {
		return ZipInspectResult{Encrypted: true}
	}
	return ZipInspectResult{}
}
