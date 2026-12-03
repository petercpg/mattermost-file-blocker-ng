package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"testing"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// fetchRecord is one FetchRange call: what was asked for and what came back.
type fetchRecord struct {
	start, length int64
	got           int
}

// fakeRangeFetcher is an in-memory rangeFetcher that records every call,
// so tests can prove the inspector coalesces reads instead of downloading
// the whole object.
type fakeRangeFetcher struct {
	data      []byte
	statCalls int
	fetches   []fetchRecord
	failStat  bool
	// failFrom makes fetches with start >= failFrom fail (-1 = never).
	failFrom int64
}

func (f *fakeRangeFetcher) Stat(ctx context.Context, key string) (int64, error) {
	f.statCalls++
	if f.failStat {
		return 0, errors.New("stat failed")
	}
	return int64(len(f.data)), nil
}

func (f *fakeRangeFetcher) FetchRange(ctx context.Context, key string, start, length int64) ([]byte, error) {
	rec := fetchRecord{start: start, length: length}
	if f.failFrom >= 0 && start >= f.failFrom {
		f.fetches = append(f.fetches, rec)
		return nil, errors.New("fetch failed")
	}
	if start >= int64(len(f.data)) {
		f.fetches = append(f.fetches, rec)
		return nil, nil
	}
	end := start + length
	if end > int64(len(f.data)) {
		end = int64(len(f.data))
	}
	chunk := bytes.Clone(f.data[start:end])
	rec.got = len(chunk)
	f.fetches = append(f.fetches, rec)
	return chunk, nil
}

func (f *fakeRangeFetcher) totalFetched() int64 {
	var n int64
	for _, r := range f.fetches {
		n += int64(r.got)
	}
	return n
}

// zipEntry is one entry of an ordered test ZIP (map order is random, so
// tests that depend on entry order build the archive explicitly).
type zipEntry struct {
	name string
	data []byte
}

func buildOrderedZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		require.NoError(t, err)
		_, err = w.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// s3ServerConfig returns a server config with an S3 file backend.
func s3ServerConfig(maxFileSize int64) *model.Config {
	driver := "amazons3"
	endpoint := "storage.googleapis.com"
	bucket := "moea-bucket"
	accessKey := "GOOG-ACCESS"
	secretKey := "secret"
	region := "asia-east1"
	ssl := true
	return &model.Config{
		FileSettings: model.FileSettings{
			DriverName:              &driver,
			MaxFileSize:             &maxFileSize,
			AmazonS3Endpoint:        &endpoint,
			AmazonS3Bucket:          &bucket,
			AmazonS3AccessKeyId:     &accessKey,
			AmazonS3SecretAccessKey: &secretKey,
			AmazonS3Region:          &region,
			AmazonS3SSL:             &ssl,
		},
	}
}

// pluginWithS3 builds a plugin whose GetConfig answers an S3 backend and
// whose S3 fetcher comes from newFetcher. It restores newS3RangeFetcher
// after the test.
func pluginWithS3(t *testing.T, api *plugintest.API, cfg *Configuration, maxFileSize int64, newFetcher func(*model.FileSettings) (rangeFetcher, error)) *Plugin {
	t.Helper()
	api.On("GetUser", mock.Anything).Return(nonAdminUser(), nil)
	api.On("GetConfig").Return(s3ServerConfig(maxFileSize))
	old := newS3RangeFetcher
	newS3RangeFetcher = newFetcher
	t.Cleanup(func() { newS3RangeFetcher = old })
	p := &Plugin{}
	p.API = api
	p.setConfiguration(cfg)
	return p
}

func fakeFetcherCtor(fetcher rangeFetcher) func(*model.FileSettings) (rangeFetcher, error) {
	return func(*model.FileSettings) (rangeFetcher, error) {
		return fetcher, nil
	}
}

func TestRangeReaderAt_ReadAt(t *testing.T) {
	data := []byte("abcdefghijklmnopqrstuvwxyz")
	fetcher := &fakeRangeFetcher{data: data, failFrom: -1}
	rr := newRangeReaderAt(fetcher, "key", int64(len(data)))

	buf := make([]byte, 3)
	n, err := rr.ReadAt(buf, 1)
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.Equal(t, []byte("bcd"), buf)

	// Past the end.
	_, err = rr.ReadAt(buf, int64(len(data)))
	assert.ErrorIs(t, err, io.EOF)

	// Negative offset.
	_, err = rr.ReadAt(buf, -1)
	assert.Error(t, err)

	// Short read at the tail.
	tail := make([]byte, 10)
	n, err = rr.ReadAt(tail, 20)
	require.NoError(t, err)
	assert.Equal(t, 6, n)
	assert.Equal(t, []byte("uvwxyz"), tail[:n])
}

func TestRangeReaderAt_CoalescesBlocks(t *testing.T) {
	// 300 small reads across a 300 KiB object collapse into 5 block
	// fetches (300 KiB / 64 KiB), the tail prefetch included.
	data := bytes.Repeat([]byte("x"), 300<<10)
	fetcher := &fakeRangeFetcher{data: data, failFrom: -1}
	rr := newRangeReaderAt(fetcher, "key", int64(len(data)))

	buf := make([]byte, 100)
	for off := int64(0); off < int64(len(data)); off += 1000 {
		_, err := rr.ReadAt(buf, off)
		require.NoError(t, err)
	}
	assert.Len(t, fetcher.fetches, 5, "300 small reads must collapse into 5 block fetches")
	for _, rec := range fetcher.fetches {
		assert.Equal(t, int64(0), rec.start%rangeBlockSize, "fetches must be 64 KiB aligned")
	}
}

func TestRangeReaderAt_StickyError(t *testing.T) {
	// A failed prefetch is sticky: later reads fail without new requests.
	fetcher := &fakeRangeFetcher{data: []byte("hello"), failFrom: 0}
	rr := newRangeReaderAt(fetcher, "key", 5)
	assert.Error(t, rr.Err())

	buf := make([]byte, 3)
	_, err := rr.ReadAt(buf, 0)
	assert.Error(t, err)
	assert.Len(t, fetcher.fetches, 1, "a sticky error must not trigger more fetches")
}

func TestRangeReaderAt_ZipInspectionWithoutFullDownload(t *testing.T) {
	// A ~5 MB archive whose first entry is blocked by name: inspection
	// stops at the central directory without fetching any entry data.
	pe := []byte{0x4D, 0x5A, 0x90, 0x00}
	rng := rand.New(rand.NewSource(1))
	big := make([]byte, 5<<20)
	_, err := rng.Read(big)
	require.NoError(t, err)
	zipBytes := buildOrderedZip(t, []zipEntry{
		{name: "evil.exe", data: pe},
		{name: "big.bin", data: big},
	})
	require.Greater(t, len(zipBytes), 5<<20)

	fetcher := &fakeRangeFetcher{data: zipBytes, failFrom: -1}
	rr := newRangeReaderAt(fetcher, "20261129/archive.zip", int64(len(zipBytes)))
	res := filter.InspectZipContent(rr, int64(len(zipBytes)), func(ext string) bool { return ext == "exe" }, filter.ZipInspectConfig{Budget: 50 << 20})
	assert.True(t, res.Blocked)
	assert.Contains(t, res.ViolatingFile, "evil.exe")
	assert.LessOrEqual(t, len(fetcher.fetches), 3, "inspection must not fetch entry data")
	assert.Less(t, fetcher.totalFetched(), int64(1<<20), "fetched bytes must stay far below the archive size")
}

func TestFileWillBeUploaded_ClosedReaderS3RangeZip(t *testing.T) {
	// F1 via S3 Range: closed stream, Size -1, ZIP with a blocked inner
	// file is rejected without downloading the archive.
	api := &plugintest.API{}
	pe := []byte{0x4D, 0x5A, 0x90, 0x00}
	rng := rand.New(rand.NewSource(1))
	big := make([]byte, 5<<20)
	_, err := rng.Read(big)
	require.NoError(t, err)
	zipBytes := buildOrderedZip(t, []zipEntry{
		{name: "evil.exe", data: pe},
		{name: "big.bin", data: big},
	})
	fetcher := &fakeRangeFetcher{data: zipBytes, failFrom: -1}
	p := pluginWithS3(t, api, fullCheckConfig(), 50<<20, fakeFetcherCtor(fetcher))
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	out := &bytes.Buffer{}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), out)
	assert.NotEmpty(t, rejectMsg, "ZIP with a blocked inner file must be rejected via S3 Range")
	assert.Zero(t, out.Len(), "output must stay untouched")
	assert.Equal(t, 1, fetcher.statCalls, "true size must be resolved via Stat when Size is -1")
	assert.Less(t, fetcher.totalFetched(), int64(1<<20), "inspection must not download the 5 MB archive")
	assert.LessOrEqual(t, len(fetcher.fetches), 4)
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderS3RangeInnerMagic(t *testing.T) {
	// Inner magic via range: a .txt entry carrying PE bytes is blocked,
	// with only a few block fetches.
	api := &plugintest.API{}
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	rng := rand.New(rand.NewSource(1))
	big := make([]byte, 5<<20)
	_, err := rng.Read(big)
	require.NoError(t, err)
	zipBytes := buildOrderedZip(t, []zipEntry{
		{name: "notes.txt", data: pe},
		{name: "big.bin", data: big},
	})
	fetcher := &fakeRangeFetcher{data: zipBytes, failFrom: -1}
	p := pluginWithS3(t, api, fullCheckConfig(), 50<<20, fakeFetcherCtor(fetcher))
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.NotEmpty(t, rejectMsg, "a .txt entry carrying PE bytes must be rejected via S3 Range")
	assert.Less(t, fetcher.totalFetched(), int64(1<<20), "inspection must not download the 5 MB archive")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderS3RangeMagic(t *testing.T) {
	// Closed stream, Size -1, PE renamed to .pdf: the 1 MiB magic fetch
	// catches it, with no Stat call (no size needed for a non-ZIP).
	api := &plugintest.API{}
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	fetcher := &fakeRangeFetcher{data: pe, failFrom: -1}
	p := pluginWithS3(t, api, fullCheckConfig(), 50<<20, fakeFetcherCtor(fetcher))
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.NotEmpty(t, rejectMsg, "PE renamed to .pdf must be rejected via S3 Range")
	assert.Zero(t, fetcher.statCalls, "magic-only inspection needs no size resolution")
	require.Len(t, fetcher.fetches, 2, "magic-only inspection is a 512 B head fetch plus the 1 MiB window")
	assert.Equal(t, int64(0), fetcher.fetches[0].start)
	assert.Equal(t, int64(512), fetcher.fetches[0].length)
	assert.Equal(t, int64(0), fetcher.fetches[1].start)
	assert.Equal(t, int64(1<<20), fetcher.fetches[1].length)
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderS3RangeUsesKnownSize(t *testing.T) {
	// A positive info.Size is trusted: no Stat call.
	api := &plugintest.API{}
	zipBytes := buildTestZip(t, map[string][]byte{"notes.txt": []byte("hello")})
	fetcher := &fakeRangeFetcher{data: zipBytes, failFrom: -1}
	p := pluginWithS3(t, api, fullCheckConfig(), 50<<20, fakeFetcherCtor(fetcher))

	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: int64(len(zipBytes)), CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.Empty(t, rejectMsg, "a clean ZIP must be allowed")
	assert.Zero(t, fetcher.statCalls, "a positive info.Size must be trusted, no Stat call")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderS3RangeFailureFailsClosed(t *testing.T) {
	// The tail prefetch fails: the ranged reads cannot be trusted, so
	// the upload fails closed instead of passing as clean.
	api := &plugintest.API{}
	rng := rand.New(rand.NewSource(1))
	big := make([]byte, 100<<10)
	_, err := rng.Read(big)
	require.NoError(t, err)
	zipBytes := buildOrderedZip(t, []zipEntry{
		{name: "notes.txt", data: []byte("hello")},
		{name: "big.bin", data: big},
	})
	require.Greater(t, len(zipBytes), 64<<10, "the archive must span more than one 64 KiB block")
	fetcher := &fakeRangeFetcher{data: zipBytes, failFrom: 64 << 10}
	p := pluginWithS3(t, api, fullCheckConfig(), 50<<20, fakeFetcherCtor(fetcher))
	api.On("LogError", anyArgs(7)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "archive.zip", Path: "20261129/archive.zip",
		MimeType: "application/zip", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.NotEmpty(t, rejectMsg, "a ranged read failure must fail closed")
	api.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderS3InitFailureFallsBack(t *testing.T) {
	// S3 client init failure falls back to ReadFile.
	api := &plugintest.API{}
	p := pluginWithS3(t, api, fullCheckConfig(), 50<<20, func(*model.FileSettings) (rangeFetcher, error) {
		return nil, errors.New("no S3 client")
	})
	pe := []byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	api.On("ReadFile", "20261129/report.pdf").Return(pe, nil)
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "report.pdf", Path: "20261129/report.pdf",
		MimeType: "application/pdf", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.NotEmpty(t, rejectMsg, "PE renamed to .pdf must be rejected via the ReadFile fallback")
	api.AssertExpectations(t)
}

func TestPrefixedObjectKey(t *testing.T) {
	prefix := "mattermost/"
	fs := &model.FileSettings{AmazonS3PathPrefix: &prefix}
	assert.Equal(t, "mattermost/20261129/archive.zip", prefixedObjectKey(fs, "20261129/archive.zip"))

	empty := ""
	fs = &model.FileSettings{AmazonS3PathPrefix: &empty}
	assert.Equal(t, "20261129/archive.zip", prefixedObjectKey(fs, "20261129/archive.zip"))

	fs = &model.FileSettings{}
	assert.Equal(t, "20261129/archive.zip", prefixedObjectKey(fs, "20261129/archive.zip"))
}

func TestBuildS3ClientValidation(t *testing.T) {
	endpoint := "storage.googleapis.com"
	bucket := "moea-bucket"
	key := "GOOG-ACCESS"
	secret := "secret"

	_, err := buildS3Client(&model.FileSettings{})
	assert.Error(t, err, "missing endpoint must fail")

	_, err = buildS3Client(&model.FileSettings{AmazonS3Endpoint: &endpoint, AmazonS3Bucket: &bucket})
	assert.Error(t, err, "missing credentials must fail")

	_, err = buildS3Client(&model.FileSettings{
		AmazonS3Endpoint:        &endpoint,
		AmazonS3Bucket:          &bucket,
		AmazonS3AccessKeyId:     &key,
		AmazonS3SecretAccessKey: &secret,
	})
	assert.NoError(t, err, "complete HMAC config must build a client (no network call)")
}

func TestFileWillBeUploaded_ClosedReaderS3Range7z(t *testing.T) {
	// Encrypted 7z via S3 Range: closed stream, Size -1, the tail header
	// is fetched by range — head + tail fetches only, no whole download.
	api := &plugintest.API{}
	enc := buildTest7z(t, true)
	fetcher := &fakeRangeFetcher{data: enc, failFrom: -1}
	cfg := fullCheckConfig()
	cfg.BlockEncryptedArchives = true
	p := pluginWithS3(t, api, cfg, 50<<20, fakeFetcherCtor(fetcher))
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "archive.7z", Path: "20261129/archive.7z",
		MimeType: "application/x-7z-compressed", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	out := &bytes.Buffer{}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), out)
	assert.NotEmpty(t, rejectMsg, "an encrypted 7z must be rejected via S3 Range")
	assert.Contains(t, rejectMsg, "encrypted content")
	assert.Zero(t, out.Len(), "output must stay untouched")
	assert.Equal(t, 1, fetcher.statCalls, "true size must be resolved via Stat when Size is -1")
	assert.Less(t, fetcher.totalFetched(), int64(1<<20), "inspection must not download the whole object")
	api.AssertExpectations(t)

	// Plain 7z via the same path is allowed.
	api2 := &plugintest.API{}
	plain := buildTest7z(t, false)
	fetcher2 := &fakeRangeFetcher{data: plain, failFrom: -1}
	p2 := pluginWithS3(t, api2, cfg, 50<<20, fakeFetcherCtor(fetcher2))
	_, rejectMsg = p2.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.Empty(t, rejectMsg, "a plain 7z must be allowed via S3 Range")
	api2.AssertExpectations(t)
}

func TestFileWillBeUploaded_ClosedReaderS3RangeEncryptedRAR(t *testing.T) {
	// Encrypted RAR via S3 Range: closed stream, Size -1. The 1 MiB
	// magic fetch gives ValidateFile the header bytes for the walk.
	api := &plugintest.API{}
	rar := testRAR4(true)
	fetcher := &fakeRangeFetcher{data: rar, failFrom: -1}
	cfg := fullCheckConfig()
	cfg.BlockEncryptedArchives = true
	p := pluginWithS3(t, api, cfg, 50<<20, fakeFetcherCtor(fetcher))
	api.On("LogWarn", anyArgs(13)...).Return()

	info := &model.FileInfo{
		Id: "file1", Name: "secret.rar", Path: "20261129/secret.rar",
		MimeType: "application/x-rar-compressed", Size: -1, CreatorId: "user1", ChannelId: "chan1",
	}
	_, rejectMsg := p.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.NotEmpty(t, rejectMsg, "an encrypted RAR must be rejected via S3 Range")
	assert.Contains(t, rejectMsg, "encrypted content")
	api.AssertExpectations(t)

	// Plain RAR via the same path is allowed (honest .rar name, deep
	// inspection passes it, the walk finds no encryption).
	api2 := &plugintest.API{}
	plain := testRAR4(false)
	fetcher2 := &fakeRangeFetcher{data: plain, failFrom: -1}
	p2 := pluginWithS3(t, api2, cfg, 50<<20, fakeFetcherCtor(fetcher2))
	_, rejectMsg = p2.FileWillBeUploaded(&plugin.Context{}, info, bytes.NewReader(nil), &bytes.Buffer{})
	assert.Empty(t, rejectMsg, "a plain RAR must be allowed via S3 Range")
	api2.AssertExpectations(t)
}
