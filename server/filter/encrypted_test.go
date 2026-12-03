package filter

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- RAR 4 builders (layout per the RAR 4 blocks page) ---

// rar4Block builds one RAR 4 block: 7-byte block header, ADD_SIZE at
// offset 7 when flag 0x8000 is set (PACK_SIZE for a file header), body,
// then the data area.
func rar4Block(blockType byte, flags uint16, body, data []byte) []byte {
	headSize := 7 + len(body)
	if flags&0x8000 != 0 {
		headSize += 4 // ADD_SIZE / PACK_SIZE
	}
	buf := new(bytes.Buffer)
	// HEAD_CRC is unchecked by the walk; binary.Write to a bytes.Buffer
	// cannot fail.
	_ = binary.Write(buf, binary.LittleEndian, uint16(0))
	buf.WriteByte(blockType)
	_ = binary.Write(buf, binary.LittleEndian, flags)
	_ = binary.Write(buf, binary.LittleEndian, uint16(headSize))
	if flags&0x8000 != 0 {
		_ = binary.Write(buf, binary.LittleEndian, uint32(len(data)))
	}
	buf.Write(body)
	buf.Write(data)
	return buf.Bytes()
}

// rar4MainHeader builds a RAR 4 archive header (type 0x73).
func rar4MainHeader(t *testing.T, encryptedHeaders bool) []byte {
	t.Helper()
	flags := uint16(0)
	if encryptedHeaders {
		flags |= 0x0080 // MHD_PASSWORD
	}
	body := make([]byte, 6) // RESERVED1 (2) + RESERVED2 (4)
	return rar4Block(0x73, flags, body, nil)
}

// rar4FileHeader builds a RAR 4 file header (type 0x74) with a small
// stored file.
func rar4FileHeader(t *testing.T, name string, encrypted bool, data []byte) []byte {
	t.Helper()
	flags := uint16(0x8000) // ADD_SIZE present
	if encrypted {
		flags |= 0x0004 // LHD_PASSWORD
	}
	body := new(bytes.Buffer)
	require.NoError(t, binary.Write(body, binary.LittleEndian, uint32(len(data)))) // UNP_SIZE
	body.WriteByte(2)                                                              // HOST_OS: Win32
	require.NoError(t, binary.Write(body, binary.LittleEndian, uint32(0)))         // FILE_CRC
	require.NoError(t, binary.Write(body, binary.LittleEndian, uint32(0)))         // FTIME
	body.WriteByte(29)                                                             // UNP_VER: RAR 2.9
	body.WriteByte(0x30)                                                           // METHOD: storing
	require.NoError(t, binary.Write(body, binary.LittleEndian, uint16(len(name))))
	require.NoError(t, binary.Write(body, binary.LittleEndian, uint32(0))) // ATTR
	body.WriteString(name)
	return rar4Block(0x74, flags, body.Bytes(), data)
}

// rar4Archive assembles a RAR 4 archive from whole blocks.
func rar4Archive(blocks ...[]byte) []byte {
	buf := new(bytes.Buffer)
	buf.Write(rar4Signature)
	for _, b := range blocks {
		buf.Write(b)
	}
	return buf.Bytes()
}

func TestSniffEncryptedRAR_RAR4(t *testing.T) {
	plain := rar4Archive(
		rar4MainHeader(t, false),
		rar4FileHeader(t, "notes.txt", false, []byte("hello")),
		rar4Block(0x7B, 0, nil, nil), // end of archive
	)
	encrypted, conclusive := SniffEncryptedRAR(plain)
	assert.False(t, encrypted)
	assert.True(t, conclusive, "a complete plain archive walks to the end block")

	encFile := rar4Archive(
		rar4MainHeader(t, false),
		rar4FileHeader(t, "secret.txt", true, []byte("hello")),
		rar4Block(0x7B, 0, nil, nil),
	)
	encrypted, conclusive = SniffEncryptedRAR(encFile)
	assert.True(t, encrypted, "LHD_PASSWORD on a file header means encrypted")
	assert.True(t, conclusive)

	encHeaders := rar4Archive(
		rar4MainHeader(t, true),
		rar4FileHeader(t, "notes.txt", false, []byte("hello")),
		rar4Block(0x7B, 0, nil, nil),
	)
	encrypted, conclusive = SniffEncryptedRAR(encHeaders)
	assert.True(t, encrypted, "MHD_PASSWORD means the block headers are encrypted")
	assert.True(t, conclusive)

	// The first file's data runs past the bytes available: the walk
	// cannot see the headers after it, so the verdict is inconclusive
	// (the file is not blocked on this check).
	truncated := rar4Archive(
		rar4MainHeader(t, false),
		rar4FileHeader(t, "big.bin", false, bytes.Repeat([]byte("A"), 64)),
	)
	truncated = truncated[:len(truncated)-32] // cut inside the file data
	encrypted, conclusive = SniffEncryptedRAR(truncated)
	assert.False(t, encrypted)
	assert.False(t, conclusive, "a walk that runs out of bytes must not claim a verdict")
}

// --- RAR 5 builders ---

func encodeRAR5Vint(v uint64) []byte {
	var b []byte
	for {
		c := byte(v & 0x7F)
		v >>= 7
		if v == 0 {
			return append(b, c)
		}
		b = append(b, c|0x80)
	}
}

// rar5ExtraRecord builds one extra record: size vint (counted from the
// type field), type vint, data.
func rar5ExtraRecord(recType uint64, data []byte) []byte {
	typeBytes := encodeRAR5Vint(recType)
	buf := new(bytes.Buffer)
	buf.Write(encodeRAR5Vint(uint64(len(typeBytes) + len(data))))
	buf.Write(typeBytes)
	buf.Write(data)
	return buf.Bytes()
}

// rar5Header builds one RAR 5 header: CRC32 (4, unchecked) | header size
// vint | type | flags | extra area size | data size | extra area, then
// the data area.
func rar5Header(headerType, headerFlags uint64, extra, data []byte) []byte {
	body := new(bytes.Buffer)
	body.Write(encodeRAR5Vint(headerType))
	body.Write(encodeRAR5Vint(headerFlags))
	if headerFlags&0x0001 != 0 {
		body.Write(encodeRAR5Vint(uint64(len(extra))))
	}
	if headerFlags&0x0002 != 0 {
		body.Write(encodeRAR5Vint(uint64(len(data))))
	}
	body.Write(extra)
	out := new(bytes.Buffer)
	out.Write([]byte{0, 0, 0, 0}) // CRC32, unchecked by the walk
	out.Write(encodeRAR5Vint(uint64(body.Len())))
	out.Write(body.Bytes())
	out.Write(data)
	return out.Bytes()
}

func rar5Archive(headers ...[]byte) []byte {
	buf := new(bytes.Buffer)
	buf.Write(rar5Signature)
	for _, h := range headers {
		buf.Write(h)
	}
	return buf.Bytes()
}

func TestSniffEncryptedRAR_RAR5(t *testing.T) {
	plain := rar5Archive(
		rar5Header(1, 0, nil, nil),                  // main
		rar5Header(2, 0x0002, nil, []byte("hello")), // file, data only
		rar5Header(5, 0, nil, nil),                  // end
	)
	encrypted, conclusive := SniffEncryptedRAR(plain)
	assert.False(t, encrypted)
	assert.True(t, conclusive)

	encFile := rar5Archive(
		rar5Header(1, 0, nil, nil),
		// File header with an extra area carrying the File encryption
		// record (type 01); data is one encrypted byte.
		rar5Header(2, 0x0003, rar5ExtraRecord(1, []byte{0x01}), []byte{0xAA}),
		rar5Header(5, 0, nil, nil),
	)
	encrypted, conclusive = SniffEncryptedRAR(encFile)
	assert.True(t, encrypted, "extra record type 01 means the file is encrypted")
	assert.True(t, conclusive)

	// A non-encryption extra record (type 02, File hash) does not block.
	withHash := rar5Archive(
		rar5Header(1, 0, nil, nil),
		rar5Header(2, 0x0003, rar5ExtraRecord(2, []byte{0x01, 0x02}), []byte("hello")),
		rar5Header(5, 0, nil, nil),
	)
	encrypted, conclusive = SniffEncryptedRAR(withHash)
	assert.False(t, encrypted)
	assert.True(t, conclusive)

	// Archive-encryption header (type 4) straight after the signature.
	encHeaders := rar5Archive(
		rar5Header(4, 0, nil, nil),
	)
	encrypted, conclusive = SniffEncryptedRAR(encHeaders)
	assert.True(t, encrypted, "a type-4 header means the headers are encrypted")
	assert.True(t, conclusive)

	// Truncated data area: the walk runs out of bytes.
	truncated := rar5Archive(
		rar5Header(1, 0, nil, nil),
		rar5Header(2, 0x0002, nil, bytes.Repeat([]byte("A"), 64)),
	)
	truncated = truncated[:len(truncated)-32]
	encrypted, conclusive = SniffEncryptedRAR(truncated)
	assert.False(t, encrypted)
	assert.False(t, conclusive)
}

func TestSniffEncryptedRAR_NotRAR(t *testing.T) {
	for _, content := range [][]byte{
		nil,
		[]byte("hello"),
		[]byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}, // prefix only, no version byte
		append([]byte("STUB"), rar4Signature...),   // SFX: signature not at offset 0
	} {
		encrypted, conclusive := SniffEncryptedRAR(content)
		assert.False(t, encrypted)
		assert.False(t, conclusive)
	}
}

func TestIsRarArchiveAndIs7zArchive(t *testing.T) {
	assert.True(t, IsRarArchive(rar4Signature))
	assert.True(t, IsRarArchive(rar5Signature))
	assert.False(t, IsRarArchive([]byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x02}))
	assert.True(t, Is7zArchive([]byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}))
	assert.False(t, Is7zArchive([]byte{0x37, 0x7A, 0xBC, 0xAF, 0x27}))
}

// --- 7z ---

// buildTest7z builds a minimal synthetic 7z: the 32-byte signature
// header plus a small header at offset 0. When encrypted is true the
// header carries an AES coder record (04 06 F1 07 01).
func buildTest7z(t *testing.T, encrypted bool) []byte {
	t.Helper()
	var header []byte
	if encrypted {
		// kHeader, kMainStreamsInfo, kUnpackInfo, kFolder, one folder,
		// then the AES coder record: ID size 04 + ID 06 F1 07 01.
		header = []byte{0x01, 0x04, 0x07, 0x0B, 0x01, 0x04, 0x06, 0xF1, 0x07, 0x01, 0x00}
	} else {
		header = []byte{0x01, 0x00}
	}
	sig := make([]byte, 32)
	copy(sig, []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C})
	binary.LittleEndian.PutUint64(sig[12:20], 0) // NextHeaderOffset
	binary.LittleEndian.PutUint64(sig[20:28], uint64(len(header)))
	return append(sig, header...)
}

func TestInspect7zEncryption(t *testing.T) {
	plain := buildTest7z(t, false)
	res := Inspect7zEncryption(bytes.NewReader(plain), int64(len(plain)))
	assert.False(t, res.Encrypted, "a plain 7z header has no AES marker")

	enc := buildTest7z(t, true)
	res = Inspect7zEncryption(bytes.NewReader(enc), int64(len(enc)))
	assert.True(t, res.Encrypted, "an AES coder in the header means encrypted")

	// Unparseable headers are inconclusive, not blocked.
	res = Inspect7zEncryption(bytes.NewReader([]byte{0x37, 0x7A}), 2)
	assert.False(t, res.Encrypted, "a truncated signature header must not block")

	res = Inspect7zEncryption(bytes.NewReader([]byte("not a 7z archive at all, just text........")), 40)
	assert.False(t, res.Encrypted, "non-7z bytes must not block")

	// NextHeaderSize over the 1 MiB scan cap: not scanned.
	huge := buildTest7z(t, true)
	binary.LittleEndian.PutUint64(huge[20:28], 2<<20)
	res = Inspect7zEncryption(bytes.NewReader(huge), int64(len(huge)))
	assert.False(t, res.Encrypted, "an oversized header is not scanned")

	// Header offset past the end of the file: not scanned.
	pastEOF := buildTest7z(t, true)
	binary.LittleEndian.PutUint64(pastEOF[12:20], 1<<20)
	res = Inspect7zEncryption(bytes.NewReader(pastEOF), int64(len(pastEOF)))
	assert.False(t, res.Encrypted, "a header past EOF is not scanned")
}
