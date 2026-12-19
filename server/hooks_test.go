package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// anyArgs returns n mock.Anything matchers, for API calls with many arguments
// (LogWarn/LogError take a message plus key/value pairs).
func anyArgs(n int) []interface{} {
	args := make([]interface{}, n)
	for i := range args {
		args[i] = mock.Anything
	}
	return args
}

func buildTestZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// buildStoredZip builds a ZIP with one uncompressed (stored) entry, so the
// archive really is about as large as the entry.
func buildStoredZip(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	require.NoError(t, err)
	_, err = w.Write(content)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// buildTest7z builds a minimal synthetic 7z: the 32-byte signature header
// plus a small header at offset 0. When encrypted is true the header
// carries an AES coder record (04 06 F1 07 01).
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

// testRAR4 returns a minimal synthetic RAR 4 archive: signature, main
// header, one small stored file ("a.txt", "hi"), end block. When
// encrypted is true the file header carries LHD_PASSWORD (0x0004).
// The layout is the RAR 4 block layout: 7-byte block header, ADD_SIZE
// (PACK_SIZE) at offset 7 when flag 0x8000 is set, then the body.
func testRAR4(encrypted bool) []byte {
	flags := []byte{0x00, 0x80} // file header flags LE: 0x8000 (ADD_SIZE)
	if encrypted {
		flags = []byte{0x04, 0x80} // 0x8004: ADD_SIZE + LHD_PASSWORD
	}
	return []byte{
		0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, // signature
		// Main header: CRC 0000, type 73, flags 0000, HEAD_SIZE 13, RESERVED 6 bytes.
		0x00, 0x00, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		// File header: CRC 0000, type 74, flags, HEAD_SIZE 37 (32+5),
		// PACK_SIZE 2, UNP_SIZE 2, HOST_OS 02, FILE_CRC 0, FTIME 0,
		// UNP_VER 29, METHOD 30, NAME_SIZE 5, ATTR 0, name "a.txt".
		0x00, 0x00, 0x74, flags[0], flags[1], 0x25, 0x00,
		0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1D, 0x30,
		0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x61, 0x2E, 0x74, 0x78, 0x74, // "a.txt"
		0x68, 0x69, // data "hi"
		// End block: CRC 0000, type 7B, flags 0000, HEAD_SIZE 7.
		0x00, 0x00, 0x7B, 0x00, 0x00, 0x07, 0x00,
	}
}

// patchZipCentralDirSize rewrites the declared uncompressed size of every
// entry in a ZIP's central directory. See filter's patchCentralDirSize.
func patchZipCentralDirSize(t *testing.T, zipBytes []byte, size uint32) []byte {
	t.Helper()
	patched := bytes.Clone(zipBytes)
	sig := []byte{0x50, 0x4B, 0x01, 0x02}
	for i := 0; i+46 <= len(patched); i++ {
		if bytes.Equal(patched[i:i+4], sig) {
			binary.LittleEndian.PutUint32(patched[i+24:i+28], size)
		}
	}
	return patched
}

func nonAdminUser() *model.User {
	return &model.User{Id: "user1", Username: "tester", Locale: "en", Roles: ""}
}

func serverConfig(maxFileSize int64) *model.Config {
	return &model.Config{
		FileSettings: model.FileSettings{
			MaxFileSize: &maxFileSize,
		},
	}
}

// pluginWithConfig builds a plugin whose API mock answers GetUser and
// GetConfig, and whose settings are the given configuration.
func pluginWithConfig(t *testing.T, api *plugintest.API, cfg *Configuration, maxFileSize int64) *Plugin {
	t.Helper()
	api.On("GetUser", mock.Anything).Return(nonAdminUser(), nil)
	api.On("GetConfig").Return(serverConfig(maxFileSize))
	p := &Plugin{}
	p.API = api
	p.setConfiguration(cfg)
	return p
}

// pluginWithoutServerConfig is pluginWithConfig without the GetConfig
// expectation: the short-circuit path never asks the server for its
// config, so a test that expects the call would fail spuriously.
func pluginWithoutServerConfig(t *testing.T, api *plugintest.API, cfg *Configuration) *Plugin {
	t.Helper()
	api.On("GetUser", mock.Anything).Return(nonAdminUser(), nil)
	p := &Plugin{}
	p.API = api
	p.setConfiguration(cfg)
	return p
}

func fullCheckConfig() *Configuration {
	return &Configuration{
		EnableBlocker:        true,
		FilterMode:           "blacklist",
		BlockedExtensions:    "exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm",
		AllowedExtensions:    "pdf, doc, docx, xls, xlsx, ppt, pptx, png, jpg, jpeg, gif, txt, zip",
		EnableDeepInspection: true,
		BlockExecutables:     true,
		BlockScripts:         true,
		BlockOfficeMacros:    true,
		BlockHTML:            true,
		BlockArchives:        true,
		InspectZipArchives:   true,
		MaxZipEntries:        1000,
		AllowSystemAdmins:    false,
	}
}

// trackingReader records whether the hook read anything from the stream.
type trackingReader struct {
	r     io.Reader
	reads int
}

func (t *trackingReader) Read(p []byte) (int, error) {
	t.reads++
	return t.r.Read(p)
}

// readZipSource reads all bytes from an inspectionContent's zipReader for
// assertions, and runs its cleanup (removing a spooled temp file).
func readZipSource(t *testing.T, ic inspectionContent) []byte {
	t.Helper()
	if ic.zipReader == nil {
		return nil
	}
	if ic.cleanup != nil {
		defer ic.cleanup()
	}
	data, err := io.ReadAll(io.NewSectionReader(ic.zipReader, 0, ic.zipSize))
	require.NoError(t, err)
	return data
}

// read7zSource is readZipSource for the sevenZReader.
func read7zSource(t *testing.T, ic inspectionContent) []byte {
	t.Helper()
	if ic.sevenZReader == nil {
		return nil
	}
	if ic.cleanup != nil {
		defer ic.cleanup()
	}
	data, err := io.ReadAll(io.NewSectionReader(ic.sevenZReader, 0, ic.sevenZSize))
	require.NoError(t, err)
	return data
}

func TestReadInspectionContent(t *testing.T) {
	cfg := filter.CheckConfig{EnableDeepInspection: true, InspectZipArchives: true}
	const capSize = 50 << 20

	// Regular file: full content is kept for deep inspection.
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	ic := readInspectionContent(bytes.NewReader(pe), &model.FileInfo{Name: "report.pdf", Size: int64(len(pe))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Nil(t, ic.zipReader)
	assert.Equal(t, pe, ic.content)
	assert.Equal(t, int64(len(pe)), ic.readBytes)

	// Closed reader (upload-session path): empty stream, non-empty size.
	ic = readInspectionContent(bytes.NewReader(nil), &model.FileInfo{Name: "report.pdf", Size: 8}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Empty(t, ic.content)
	assert.Nil(t, ic.zipReader)
	assert.Zero(t, ic.readBytes)

	// ZIP detected by PK magic even with a .txt name; content is the first
	// 512 bytes (the whole archive here, it is smaller than 512). The
	// archive itself is spooled to a temp file, not kept in memory.
	zipBytes := buildTestZip(t, map[string][]byte{"report.pdf": []byte("fake pdf")})
	ic = readInspectionContent(bytes.NewReader(zipBytes), &model.FileInfo{Name: "data.txt", Size: int64(len(zipBytes))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	require.NotNil(t, ic.zipReader)
	assert.Equal(t, zipBytes, readZipSource(t, ic))
	assert.Equal(t, zipBytes, ic.content)
	assert.Equal(t, int64(len(zipBytes)), ic.readBytes)

	// ZIP detected by case-insensitive extension.
	ic = readInspectionContent(bytes.NewReader(zipBytes), &model.FileInfo{Name: "ARCHIVE.ZIP", Size: int64(len(zipBytes))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Equal(t, zipBytes, readZipSource(t, ic))

	// A larger archive: deep-inspection content is capped at 512 bytes,
	// the ZIP source keeps the whole archive. The entry is stored
	// uncompressed so the archive is really larger than 512 bytes.
	bigZipBuf := new(bytes.Buffer)
	bigZw := zip.NewWriter(bigZipBuf)
	w, err := bigZw.CreateHeader(&zip.FileHeader{Name: "notes.txt", Method: zip.Store})
	require.NoError(t, err)
	_, err = w.Write(bytes.Repeat([]byte("A"), 600))
	require.NoError(t, err)
	require.NoError(t, bigZw.Close())
	bigZip := bigZipBuf.Bytes()
	require.Greater(t, len(bigZip), 512)
	ic = readInspectionContent(bytes.NewReader(bigZip), &model.FileInfo{Name: "archive.zip", Size: int64(len(bigZip))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Equal(t, bigZip, readZipSource(t, ic))
	assert.Len(t, ic.content, 512)

	// info.Size is ignored: a small archive whose FileInfo claims 11 MB is
	// NOT too large. Only actually-read bytes count (GCS reports -1).
	ic = readInspectionContent(bytes.NewReader(zipBytes), &model.FileInfo{Name: "archive.zip", Size: 11 << 20}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Equal(t, zipBytes, readZipSource(t, ic))
	assert.Equal(t, int64(len(zipBytes)), ic.readBytes)

	// An archive whose stream really delivers more than the cap is flagged.
	big := buildStoredZip(t, "data.bin", bytes.Repeat([]byte("A"), 2048))
	ic = readInspectionContent(bytes.NewReader(big), &model.FileInfo{Name: "archive.zip", Size: int64(len(big))}, cfg, 1024)
	assert.True(t, ic.tooLargeArchive)
	assert.Nil(t, ic.zipReader)
	assert.NotEmpty(t, ic.content)
	assert.Greater(t, ic.readBytes, int64(1024))

	// Regular content is capped at 1 MiB.
	huge := bytes.Repeat([]byte("A"), 2<<20)
	ic = readInspectionContent(bytes.NewReader(huge), &model.FileInfo{Name: "notes.txt", Size: int64(len(huge))}, cfg, capSize)
	assert.Len(t, ic.content, 1<<20)

	// Extension-only mode: the stream is not read at all.
	extOnly := filter.CheckConfig{}
	ic = readInspectionContent(bytes.NewReader(pe), &model.FileInfo{Name: "report.pdf", Size: int64(len(pe))}, extOnly, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Empty(t, ic.content)
	assert.Nil(t, ic.zipReader)
	assert.Zero(t, ic.readBytes)
}

func TestSplitInspectionContent(t *testing.T) {
	cfg := filter.CheckConfig{EnableDeepInspection: true, InspectZipArchives: true}
	const capSize = 50 << 20

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	ic := splitInspectionContent(pe, &model.FileInfo{Name: "report.pdf", Size: int64(len(pe))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Nil(t, ic.zipReader)
	assert.Equal(t, pe, ic.content)
	assert.Equal(t, int64(len(pe)), ic.readBytes)

	zipBytes := buildTestZip(t, map[string][]byte{"report.pdf": []byte("fake pdf")})
	ic = splitInspectionContent(zipBytes, &model.FileInfo{Name: "archive.zip", Size: int64(len(zipBytes))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	assert.Equal(t, zipBytes, readZipSource(t, ic))
	assert.Equal(t, zipBytes, ic.content)

	// Over-cap archive via the fallback path is flagged too: the bytes
	// actually fetched exceed the cap.
	big := buildStoredZip(t, "data.bin", bytes.Repeat([]byte("A"), 2048))
	ic = splitInspectionContent(big, &model.FileInfo{Name: "archive.zip", Size: int64(len(big))}, cfg, 1024)
	assert.True(t, ic.tooLargeArchive)
}

func TestFileWillBeUploaded_LiveStreamBlocksDisguisedPE(t *testing.T) {
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("LogWarn", anyArgs(13)...).Return()

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(pe), nil)
	assert.NotEmpty(t, rejectMsg, "PE renamed to .pdf must be rejected on the live-stream path")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderFallback(t *testing.T) {
	// F1: the stream is empty (server closed the file before the hook), but
	// ReadFile returns the stored bytes, so inspection still runs.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	api.On("ReadFile", "20261129/report.pdf").Return(pe, nil)
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
	assert.NotEmpty(t, rejectMsg, "PE renamed to .pdf must be rejected via the ReadFile fallback")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderFailClosed(t *testing.T) {
	// F1: the stream is empty AND ReadFile fails: the upload is rejected,
	// not treated as clean.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("ReadFile", mock.Anything).Return([]byte(nil), model.NewAppError("ReadFile", "file not found", nil, "", 0))
	api.On("LogError", anyArgs(7)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: 8, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
	assert.NotEmpty(t, rejectMsg, "unreadable non-empty upload must be rejected")
	// The user-facing text is the generic policy message (FormatRejectMessage
	// drops the specific reason unless a custom template uses {{reason}});
	// the specific reason is recorded via LogError, whose expectation above
	// pins this branch: any other branch would call LogWarn instead and panic.
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_GCSSizeMinusOne(t *testing.T) {
	// On GCS-backed storage info.Size is always -1: it must never be
	// trusted for a size decision. -1 means "unknown", and unknown fails
	// closed exactly like a positive size.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("ReadFile", mock.Anything).Return([]byte(nil), model.NewAppError("ReadFile", "file not found", nil, "", 0))
	api.On("LogError", anyArgs(7)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
	assert.NotEmpty(t, rejectMsg, "an unreadable upload with Size -1 (unknown) must be rejected")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_GCSSizeMinusOneWithContent(t *testing.T) {
	// Size -1 with the ReadFile fallback returning a disguised PE: the
	// content check runs on the actually-read bytes and blocks it.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	api.On("ReadFile", "20261129/report.pdf").Return(pe, nil)
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
	assert.NotEmpty(t, rejectMsg, "PE renamed to .pdf must be rejected even when Size is -1")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_EmptyFileAllowed(t *testing.T) {
	// Size 0 means the file is genuinely empty: nothing to inspect, and
	// the fail-closed rule does not trigger.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("ReadFile", mock.Anything).Return([]byte(nil), nil)

	info := &model.FileInfo{
		Id: "file1", Name: "empty.pdf", Path: "20261129/empty.pdf",
		MimeType: "application/pdf", Size: 0, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
	assert.Empty(t, rejectMsg, "a genuinely empty file must be allowed")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ExtensionOnlyReadsNothing(t *testing.T) {
	// Extension-only mode: the stream is never read and ReadFile is never
	// called, so a disguised PE renamed to .pdf passes (only the extension
	// is checked). The mock has no ReadFile expectation: any call panics.
	api := &plugintest.API{}
	extOnly := fullCheckConfig()
	extOnly.EnableDeepInspection = false
	extOnly.InspectZipArchives = false
	p := &Plugin{}
	p.API = api
	api.On("GetUser", mock.Anything).Return(nonAdminUser(), nil)
	p.setConfiguration(extOnly)

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	stream := &trackingReader{r: bytes.NewReader(pe)}
	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, stream, nil)
	assert.Empty(t, rejectMsg, "extension-only mode must not block on content it never read")
	assert.Zero(t, stream.reads, "extension-only mode must not read the stream")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_WhitelistDisguisedPE(t *testing.T) {
	// Whitelist mode: .pdf is allowed, but the magic check still runs, so
	// a PE renamed to .pdf is blocked.
	api := &plugintest.API{}
	cfg := fullCheckConfig()
	cfg.FilterMode = "whitelist"
	p := pluginWithConfig(t, api, cfg, 50<<20)
	api.On("LogWarn", anyArgs(13)...).Return()

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(pe), nil)
	assert.NotEmpty(t, rejectMsg, "PE renamed to .pdf must be rejected in whitelist mode too")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ZipBomb(t *testing.T) {
	// A zip bomb gets its own distinct rejection message, and the log
	// entry carries the numbers (13 base args + 2 extra pairs = 17).
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("LogWarn", anyArgs(17)...).Return()

	zipBytes := buildTestZip(t, map[string][]byte{"data.bin": []byte("tiny")})
	bomb := patchZipCentralDirSize(t, zipBytes, 2<<30)
	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(bomb)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(bomb), nil)
	assert.Contains(t, rejectMsg, "zip bomb", "a zip bomb must be rejected with the distinct bomb message")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ImportUploadAllowed(t *testing.T) {
	// Bulk-import session uploads have no ChannelId: they are not message
	// attachments, so the fail-closed rules do not apply to them even when
	// the stream is empty and the stored file cannot be read (during the
	// hook an import's bytes live at info.Path + ".tmp").
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("ReadFile", mock.Anything).Return([]byte(nil), model.NewAppError("ReadFile", "file not found", nil, "", 0))

	info := &model.FileInfo{
		Id: "file1", Name: "import.jsonl", Path: "import/file1_import.jsonl",
		MimeType: "application/octet-stream", Size: 1024, CreatorId: "user1", ChannelId: "",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
	assert.Empty(t, rejectMsg, "bulk-import uploads must not be rejected by the fail-closed rule")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ImportTooLargeZipAllowed(t *testing.T) {
	// Same scope rule for the over-cap archive rejection: an import zip
	// larger than MaxFileSize is allowed through, it is not a message
	// attachment.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 1024)

	zipBytes := buildStoredZip(t, "data.bin", bytes.Repeat([]byte("A"), 2048))
	info := &model.FileInfo{
		Id: "file1", Name: "import.zip", Path: "import/file1_import.zip",
		MimeType: "application/zip", Size: int64(len(zipBytes)), CreatorId: "user1", ChannelId: "",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(zipBytes), nil)
	assert.Empty(t, rejectMsg, "bulk-import archives must not be rejected by the size cap")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_TooLargeZipRejected(t *testing.T) {
	// An archive whose bytes actually delivered exceed the server's
	// MaxFileSize is rejected, not silently passed. The cap is MaxFileSize,
	// not a plugin-side 10 MB: here MaxFileSize is 1 KB in the mock config.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 1024)

	zipBytes := buildStoredZip(t, "data.bin", bytes.Repeat([]byte("A"), 2048))
	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(zipBytes)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(zipBytes), nil)
	assert.NotEmpty(t, rejectMsg, "archive over MaxFileSize must be rejected")
	// No LogWarn/LogError expectation is set: the too-large branch returns
	// before any logging, so taking any other branch would panic on an
	// unexpected mock call.
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_LargeZipWithinMaxFileSizeAllowed(t *testing.T) {
	// The old 10 MB plugin cap is gone: an archive larger than 10 MB but
	// within MaxFileSize is inspected, not rejected outright. Random bytes
	// keep the archive incompressible so it really is large.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)

	rng := rand.New(rand.NewSource(1))
	data := make([]byte, 11<<20)
	_, err := rng.Read(data)
	require.NoError(t, err)
	zipBytes := buildStoredZip(t, "data.bin", data)
	require.Greater(t, len(zipBytes), 10<<20)

	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(zipBytes)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(zipBytes), nil)
	assert.Empty(t, rejectMsg, "an archive within MaxFileSize must be inspected, not rejected for size")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ShortCircuitBlockedExtensionReadsNothing(t *testing.T) {
	// Gap 1: a blacklisted extension is rejected before any byte is read,
	// even with deep inspection and ZIP inspection enabled. The mock has
	// no ReadFile expectation: any call panics.
	api := &plugintest.API{}
	p := pluginWithoutServerConfig(t, api, fullCheckConfig())
	api.On("LogWarn", anyArgs(13)...).Return()

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	stream := &trackingReader{r: bytes.NewReader(pe)}
	out := &bytes.Buffer{}
	info := &model.FileInfo{
		Id: "file1", Name: "evil.exe", Path: "20261129/evil.exe",
		MimeType: "application/octet-stream", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, stream, out)
	assert.NotEmpty(t, rejectMsg, "blacklisted extension must be rejected")
	assert.Zero(t, stream.reads, "short-circuit must not read the stream")
	assert.Zero(t, out.Len(), "output must stay untouched")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ShortCircuitMacroExtensionReadsNothing(t *testing.T) {
	// A macro-format extension is rejected by the macro checkbox before
	// any byte is read, even when the extension is not in the denylist
	// (.dotm is not in fullCheckConfig's denylist). The mock has no
	// ReadFile expectation: any call panics.
	api := &plugintest.API{}
	p := pluginWithoutServerConfig(t, api, fullCheckConfig())
	api.On("LogWarn", anyArgs(13)...).Return()

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	stream := &trackingReader{r: bytes.NewReader(pe)}
	out := &bytes.Buffer{}
	info := &model.FileInfo{
		Id: "file1", Name: "report.dotm", Path: "20261129/report.dotm",
		MimeType: "application/octet-stream", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, stream, out)
	assert.NotEmpty(t, rejectMsg, "macro-format extension must be rejected")
	assert.Zero(t, stream.reads, "short-circuit must not read the stream")
	assert.Zero(t, out.Len(), "output must stay untouched")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ShortCircuitWhitelistReadsNothing(t *testing.T) {
	// Gap 1, whitelist mode: a name whose extension is not allowed is
	// rejected before any byte is read.
	api := &plugintest.API{}
	cfg := fullCheckConfig()
	cfg.FilterMode = "whitelist"
	p := pluginWithoutServerConfig(t, api, cfg)
	api.On("LogWarn", anyArgs(13)...).Return()

	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	stream := &trackingReader{r: bytes.NewReader(pe)}
	out := &bytes.Buffer{}
	info := &model.FileInfo{
		Id: "file1", Name: "evil.exe", Path: "20261129/evil.exe",
		MimeType: "application/octet-stream", Size: int64(len(pe)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, stream, out)
	assert.NotEmpty(t, rejectMsg, "extension outside the allowlist must be rejected")
	assert.Zero(t, stream.reads, "short-circuit must not read the stream")
	assert.Zero(t, out.Len(), "output must stay untouched")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_AcceptLeavesOutputUntouched(t *testing.T) {
	// A clean upload is allowed and the output writer stays empty, so the
	// server never rewrites the stored file (see upstream #37323).
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)

	out := &bytes.Buffer{}
	info := &model.FileInfo{
		Id: "file1", Name: "notes.txt", Path: "20261129/notes.txt",
		MimeType: "text/plain", Size: 12, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader([]byte("hello, world")), out)
	assert.Empty(t, rejectMsg, "a clean file must be allowed")
	assert.Zero(t, out.Len(), "output must stay untouched on the accept path")
	api.AssertExpectations(t)
}

func countTempFiles(t *testing.T, prefix string) int {
	t.Helper()
	entries, err := os.ReadDir(os.TempDir())
	require.NoError(t, err)
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			n++
		}
	}
	return n
}

func countTempZips(t *testing.T) int {
	return countTempFiles(t, "mm-zip-")
}

func countTemp7z(t *testing.T) int {
	return countTempFiles(t, "mm-7z-")
}

func TestFileWillBeUploaded_LiveZipTempFileCleanedUp(t *testing.T) {
	// Gap 2A: a live ZIP is spooled to a temp file for inspection, and
	// the temp file is removed on both the accept and the reject path.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("LogWarn", anyArgs(13)...).Return()

	before := countTempZips(t)

	clean := buildTestZip(t, map[string][]byte{"notes.txt": []byte("hello")})
	out := &bytes.Buffer{}
	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(clean)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(clean), out)
	assert.Empty(t, rejectMsg, "a clean ZIP must be allowed")
	assert.Zero(t, out.Len(), "output must stay untouched")
	assert.Equal(t, before, countTempZips(t), "accepted ZIP must not leave a temp file")

	evil := buildTestZip(t, map[string][]byte{"evil.exe": []byte{0x4D, 0x5A, 0x90, 0x00}})
	info.Size = int64(len(evil))
	out.Reset()
	_, rejectMsg = p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(evil), out)
	assert.NotEmpty(t, rejectMsg, "a ZIP with a blocked inner file must be rejected")
	assert.Zero(t, out.Len(), "output must stay untouched")
	assert.Equal(t, before, countTempZips(t), "rejected ZIP must not leave a temp file")
	api.AssertExpectations(t)
}

// buildManyEntryZip builds a ZIP with n empty entries named file0000.txt...
func buildManyEntryZip(t *testing.T, n int) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for i := 0; i < n; i++ {
		w, err := zw.Create(fmt.Sprintf("file%04d.txt", i))
		require.NoError(t, err)
		_, err = w.Write(nil)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestFileWillBeUploaded_MaxZipEntriesRejected(t *testing.T) {
	// Gap 3: a ZIP with 1001 entries is rejected at the 1000 limit.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("LogWarn", anyArgs(13)...).Return()

	zipBytes := buildManyEntryZip(t, 1001)
	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(zipBytes)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(zipBytes), &bytes.Buffer{})
	assert.NotEmpty(t, rejectMsg, "a ZIP with 1001 entries must be rejected at the 1000 limit")
	api.AssertExpectations(t)
}

func TestSpoolArchiveToTempFallback(t *testing.T) {
	// When no temp file can be created (TMPDIR unusable), the ZIP is
	// buffered in memory instead, still bounded by the cap.
	t.Setenv("TMPDIR", "/nonexistent-tmpdir-for-test")

	cfg := filter.CheckConfig{EnableDeepInspection: true, InspectZipArchives: true}
	zipBytes := buildTestZip(t, map[string][]byte{"notes.txt": []byte("hello")})
	ic := readInspectionContent(bytes.NewReader(zipBytes), &model.FileInfo{Name: "archive.zip", Size: int64(len(zipBytes))}, cfg, 50<<20)
	assert.False(t, ic.tooLargeArchive)
	require.NotNil(t, ic.zipReader)
	_, isFile := ic.zipReader.(*os.File)
	assert.False(t, isFile, "without a temp dir the archive must fall back to memory")
	assert.Equal(t, zipBytes, readZipSource(t, ic))
}

// buildEncryptedTestZip builds a ZIP with one entry whose flag bit 0 is set.
func buildEncryptedTestZip(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store, Flags: 1})
	require.NoError(t, err)
	_, err = w.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestReadInspectionContent_EncryptedArchives(t *testing.T) {
	const capSize = 50 << 20

	// The RAR fixture is a real archive for the detector: cross-check it
	// before using it to pin the read paths.
	enc, conclusive := filter.SniffEncryptedRAR(testRAR4(true))
	assert.True(t, enc)
	assert.True(t, conclusive)
	enc, conclusive = filter.SniffEncryptedRAR(testRAR4(false))
	assert.False(t, enc)
	assert.True(t, conclusive)

	// A 7z is spooled to a temp file for the tail-header check.
	cfg := filter.CheckConfig{EnableDeepInspection: true, InspectZipArchives: true, BlockEncryptedArchives: true}
	z7 := buildTest7z(t, true)
	ic := readInspectionContent(bytes.NewReader(z7), &model.FileInfo{Name: "archive.7z", Size: int64(len(z7))}, cfg, capSize)
	assert.False(t, ic.tooLargeArchive)
	require.NotNil(t, ic.sevenZReader)
	assert.Equal(t, z7, read7zSource(t, ic))
	assert.Equal(t, z7, ic.content)
	assert.Equal(t, int64(len(z7)), ic.readBytes)

	// A 7z over the cap fails closed with the archive message, not the
	// ZIP one. The spool does not parse, so padding is enough.
	big7z := append(bytes.Clone(z7), bytes.Repeat([]byte("A"), 2048)...)
	ic = readInspectionContent(bytes.NewReader(big7z), &model.FileInfo{Name: "archive.7z", Size: int64(len(big7z))}, cfg, 1024)
	assert.True(t, ic.tooLargeArchive)
	assert.Equal(t, "reason.archive_too_large", ic.tooLargeReasonKey)
	assert.Nil(t, ic.sevenZReader)

	// Without the toggle, a 7z is not spooled: it falls through to the
	// regular path (deep inspection keeps the bytes).
	noToggle := filter.CheckConfig{EnableDeepInspection: true, InspectZipArchives: true}
	ic = readInspectionContent(bytes.NewReader(z7), &model.FileInfo{Name: "archive.7z", Size: int64(len(z7))}, noToggle, capSize)
	assert.Nil(t, ic.sevenZReader)
	assert.Equal(t, z7, ic.content)

	// A RAR is read up to the 1 MiB window for the header walk even
	// with deep inspection off.
	rarOnly := filter.CheckConfig{BlockEncryptedArchives: true}
	rar := testRAR4(true)
	ic = readInspectionContent(bytes.NewReader(rar), &model.FileInfo{Name: "secret.rar", Size: int64(len(rar))}, rarOnly, capSize)
	assert.Equal(t, rar, ic.content)
	assert.Equal(t, int64(len(rar)), ic.readBytes)

	// Without the toggle (and without deep inspection), a RAR's bytes
	// are not read at all.
	ic = readInspectionContent(bytes.NewReader(rar), &model.FileInfo{Name: "secret.rar", Size: int64(len(rar))}, filter.CheckConfig{}, capSize)
	assert.Empty(t, ic.content)
	assert.Zero(t, ic.readBytes)
}

func TestFileWillBeUploaded_Live7zTempFileCleanedUp(t *testing.T) {
	// A live 7z is spooled to a temp file for the tail-header check, and
	// the temp file is removed on both the accept and the reject path.
	api := &plugintest.API{}
	cfg := fullCheckConfig()
	cfg.BlockEncryptedArchives = true
	p := pluginWithConfig(t, api, cfg, 50<<20)
	api.On("LogWarn", anyArgs(13)...).Return()

	before := countTemp7z(t)

	clean := buildTest7z(t, false)
	out := &bytes.Buffer{}
	info := &model.FileInfo{
		Id: "file1", Name: "archive.7z", Path: "20261129/archive.7z",
		MimeType: "application/x-7z-compressed", Size: int64(len(clean)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(clean), out)
	assert.Empty(t, rejectMsg, "a plain 7z must be allowed")
	assert.Zero(t, out.Len(), "output must stay untouched")
	assert.Equal(t, before, countTemp7z(t), "accepted 7z must not leave a temp file")

	enc := buildTest7z(t, true)
	info.Size = int64(len(enc))
	out.Reset()
	_, rejectMsg = p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(enc), out)
	assert.NotEmpty(t, rejectMsg, "a 7z with an encrypted header must be rejected")
	assert.Contains(t, rejectMsg, "encrypted content")
	assert.Zero(t, out.Len(), "output must stay untouched")
	assert.Equal(t, before, countTemp7z(t), "rejected 7z must not leave a temp file")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_EncryptedArchivesToggleOff(t *testing.T) {
	// With the toggle off (the default), encrypted archives pass: the
	// ZIP inspector skips the unreadable entry and a 7z is not spooled.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)

	encZip := buildEncryptedTestZip(t, "secret.txt", []byte("hidden"))
	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(encZip)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(encZip), &bytes.Buffer{})
	assert.Empty(t, rejectMsg, "an encrypted ZIP must pass with the toggle off")

	enc7z := buildTest7z(t, true)
	info.Name = "archive.7z"
	info.Path = "20261129/archive.7z"
	info.MimeType = "application/x-7z-compressed"
	info.Size = int64(len(enc7z))
	_, rejectMsg = p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(enc7z), &bytes.Buffer{})
	assert.Empty(t, rejectMsg, "an encrypted 7z must pass with the toggle off")
	api.AssertExpectations(t)
}

// channelTestConfig returns an extension-only blacklist config for
// channel-rule tests: no content is read, so only the extension layer
// decides.
func channelTestConfig() *Configuration {
	return &Configuration{
		EnableBlocker:        true,
		FilterMode:           "blacklist",
		BlockedExtensions:    "exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm, svg",
		AllowedExtensions:    "pdf, doc, docx, xls, xlsx, ppt, pptx, png, jpg, jpeg, gif, txt, zip",
		EnableDeepInspection: false,
		InspectZipArchives:   false,
		AllowSystemAdmins:    false,
	}
}

// extOnlyChannelPlugin builds a plugin with an extension-only config and a
// mock API that answers GetUser. No GetConfig expectation is set:
// extension-only uploads never ask for MaxFileSize, so the mock must not
// require the call.
func extOnlyChannelPlugin(t *testing.T, api *plugintest.API, cfg *Configuration) *Plugin {
	t.Helper()
	api.On("GetUser", mock.Anything).Return(nonAdminUser(), nil)
	p := &Plugin{}
	p.API = api
	p.setConfiguration(cfg)
	return p
}

// uploadInChannel runs the hook for a file in a channel and returns the
// rejection message ("" means allowed).
func uploadInChannel(t *testing.T, p *Plugin, name, channelID string, content []byte) string {
	t.Helper()
	info := &model.FileInfo{
		Id: "file1", Name: name, Path: "20261203/" + name,
		MimeType: "application/octet-stream", Size: int64(len(content)), CreatorId: "user1", ChannelId: channelID,
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(content), nil)
	return rejectMsg
}

func TestFileWillBeUploaded_ChannelRules(t *testing.T) {
	// Spec case 1: no channel rules at all, a blacklisted extension is
	// blocked by the global rules, exactly as before.
	t.Run("case 1: empty ChannelRules uses global rules", func(t *testing.T) {
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, channelTestConfig())
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.exe", "chan1", nil))
		api.AssertExpectations(t)
	})

	// Spec cases 2-3: the channel runs a whitelist that only allows pdf.
	// a.pdf passes; a.txt is blocked even though the global whitelist
	// allows txt — the channel rule replaces the global list entirely.
	t.Run("case 2: channel whitelist allows a listed file", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.FilterMode = "whitelist"
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		assert.Empty(t, uploadInChannel(t, p, "a.pdf", "chan1", nil))
		api.AssertExpectations(t)
	})

	t.Run("case 3: channel whitelist blocks a globally allowed file", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.FilterMode = "whitelist"
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.txt", "chan1", nil))
		api.AssertExpectations(t)
	})

	// Spec cases 4-5: the channel blacklist only adds zip. a.zip is
	// blocked by the channel rule, but a.exe is allowed: the channel list
	// replaces the global list, it does not inherit it.
	t.Run("case 4: channel blacklist adds zip", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "blacklist", "extensions": ["zip"]}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.zip", "chan1", nil))
		api.AssertExpectations(t)
	})

	t.Run("case 5: channel blacklist does not inherit the global list", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "blacklist", "extensions": ["zip"]}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		assert.Empty(t, uploadInChannel(t, p, "a.exe", "chan1", nil), "exe is in the global blacklist but not in the channel blacklist")
		api.AssertExpectations(t)
	})

	// Spec case 6: a channel in both the exemption list and ChannelRules
	// is exempt — the exemption wins.
	t.Run("case 6: channel exemption wins over a channel rule", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ExemptChannelIDs = "chan1"
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		api.On("LogDebug", anyArgs(5)...).Return()
		p := &Plugin{}
		p.API = api
		p.setConfiguration(cfg)
		assert.Empty(t, uploadInChannel(t, p, "a.exe", "chan1", nil))
		api.AssertExpectations(t)
	})

	// Spec case 7: a system admin in a channel with rules is exempt when
	// AllowSystemAdmins is on.
	t.Run("case 7: system admin bypass wins over a channel rule", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.AllowSystemAdmins = true
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		admin := &model.User{Id: "admin1", Username: "admin", Locale: "en", Roles: "system_admin"}
		api := &plugintest.API{}
		api.On("GetUser", mock.Anything).Return(admin, nil)
		api.On("LogDebug", anyArgs(5)...).Return()
		p := &Plugin{}
		p.API = api
		p.setConfiguration(cfg)
		assert.Empty(t, uploadInChannel(t, p, "a.exe", "chan1", nil))
		api.AssertExpectations(t)
	})

	// Spec case 8: a DM has no channel rule, so the global rules apply.
	t.Run("case 8: DM follows the global rules", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.exe", "dm-channel", nil))
		api.AssertExpectations(t)
	})

	// Spec case 9: the whole ChannelRules JSON is broken, so every channel
	// falls back to the global rules.
	t.Run("case 9: broken ChannelRules JSON falls back to global", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.exe", "chan1", nil), "exe is blocked by the global blacklist")
		assert.Empty(t, uploadInChannel(t, p, "a.txt", "chan1", nil), "txt is allowed by the global blacklist")
		api.AssertExpectations(t)
	})

	// Spec case 10: one bad entry and one good entry. The bad channel
	// falls back to the global rules; the good channel uses its own rule.
	t.Run("case 10: bad entry falls back, good entry applies", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{
			"chan-bad": {"mode": "allow", "extensions": ["pdf"]},
			"chan-good": {"mode": "whitelist", "extensions": ["pdf"]}
		}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.exe", "chan-bad", nil), "bad rule falls back to the global blacklist")
		assert.NotEmpty(t, uploadInChannel(t, p, "a.txt", "chan-good", nil), "good channel rule blocks txt")
		assert.Empty(t, uploadInChannel(t, p, "a.pdf", "chan-good", nil))
		api.AssertExpectations(t)
	})

	// Spec case 12: an empty extensions array is read literally, not
	// treated as a bad rule. A whitelist with no extensions blocks
	// every file in the channel; a blacklist with no extensions blocks
	// none. If the channel should follow the global rules, remove it
	// from ChannelRules.
	t.Run("case 12: empty whitelist blocks everything in the channel", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": []}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "a.pdf", "chan1", nil), "pdf is globally allowed but the empty channel whitelist blocks it")
		assert.NotEmpty(t, uploadInChannel(t, p, "a.txt", "chan1", nil))
		api.AssertExpectations(t)
	})

	t.Run("case 12: empty blacklist blocks nothing in the channel", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "blacklist", "extensions": []}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		assert.Empty(t, uploadInChannel(t, p, "a.exe", "chan1", nil), "exe is in the global blacklist but the empty channel blacklist blocks nothing")
		api.AssertExpectations(t)
	})

	// Spec case 13: a PE renamed to .pdf passes the channel whitelist's
	// extension check but is still blocked by smart format detection.
	t.Run("case 13: channel rule passes only the extension check", func(t *testing.T) {
		cfg := fullCheckConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		p := pluginWithConfig(t, api, cfg, 50<<20)
		api.On("LogWarn", anyArgs(13)...).Return()
		pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
		assert.NotEmpty(t, uploadInChannel(t, p, "a.pdf", "chan1", pe), "disguised PE must be blocked by deep inspection")
		api.AssertExpectations(t)
	})

	// Spec case 14: ZIP inner entries use the same effective rule as the
	// outer file. The entry extension is blocked only by the channel rule,
	// not by the global list — and the same archive is allowed in a
	// channel without a rule.
	t.Run("case 14: ZIP inner entries follow the channel rule", func(t *testing.T) {
		cfg := fullCheckConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "blacklist", "extensions": ["dat"]}}`
		zipBytes := buildTestZip(t, map[string][]byte{"data.dat": []byte("fake data")})

		api := &plugintest.API{}
		p := pluginWithConfig(t, api, cfg, 50<<20)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.NotEmpty(t, uploadInChannel(t, p, "archive.zip", "chan1", zipBytes))
		api.AssertExpectations(t)

		api = &plugintest.API{}
		p = pluginWithConfig(t, api, cfg, 50<<20)
		assert.Empty(t, uploadInChannel(t, p, "archive.zip", "chan2", zipBytes), "the global list does not block dat")
		api.AssertExpectations(t)
	})

	// Spec case 17: bulk-import uploads have no ChannelId, so no channel
	// rule applies and the fail-closed rules do not reject them.
	t.Run("case 17: import uploads ignore channel rules", func(t *testing.T) {
		cfg := channelTestConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		p := extOnlyChannelPlugin(t, api, cfg)
		api.On("LogWarn", anyArgs(13)...).Return()
		assert.Empty(t, uploadInChannel(t, p, "a.txt", "", nil), "import follows the global rules")
		assert.NotEmpty(t, uploadInChannel(t, p, "a.exe", "", nil), "import is still blocked by the global blacklist")
		api.AssertExpectations(t)
	})

	t.Run("case 17: import is not fail-closed by channel rules", func(t *testing.T) {
		cfg := fullCheckConfig()
		cfg.ChannelRules = `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`
		api := &plugintest.API{}
		p := pluginWithConfig(t, api, cfg, 50<<20)
		api.On("ReadFile", mock.Anything).Return([]byte(nil), model.NewAppError("ReadFile", "file not found", nil, "", 0))
		info := &model.FileInfo{
			Id: "file1", Name: "import.jsonl", Path: "import/file1_import.jsonl",
			MimeType: "application/octet-stream", Size: 1024, CreatorId: "user1", ChannelId: "",
		}
		_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), nil)
		assert.Empty(t, rejectMsg, "bulk-import uploads must not be rejected by the fail-closed rule")
		api.AssertExpectations(t)
	})
}

// panicReader simulates a parser bug triggered by a crafted file: reading
// it panics instead of returning an error.
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("crafted file") }

func TestFileWillBeUploaded_PanicRecoveredFailClosed(t *testing.T) {
	// A panic in the check must reject this upload, not kill the plugin
	// process: a crashed plugin is deactivated after a few restarts and
	// uploads then pass unchecked.
	api := &plugintest.API{}
	p := pluginWithConfig(t, api, fullCheckConfig(), 50<<20)
	api.On("LogError", anyArgs(5)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: 8, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, panicReader{}, nil)
	assert.Contains(t, rejectMsg, "internal error")
	api.AssertExpectations(t)
}
