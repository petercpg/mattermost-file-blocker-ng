package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// rangeBlockSize is the unit RangeReaderAt fetches from S3: one HTTP Range
// request per 64 KiB block, cached for the duration of one inspection.
// archive/zip parses the central directory at the end of the file with many
// small ReadAt calls; without the cache each of those would be its own
// request.
const rangeBlockSize = 64 << 10

// rangeFetcher is the minimal S3 surface RangeReaderAt needs. The production
// implementation talks to S3/GCS through minio-go; tests inject a fake.
type rangeFetcher interface {
	// Stat returns the object's exact size in bytes.
	Stat(ctx context.Context, key string) (int64, error)
	// FetchRange returns up to length bytes starting at start (fewer at EOF).
	FetchRange(ctx context.Context, key string, start, length int64) ([]byte, error)
}

// minioRangeFetcher implements rangeFetcher with a minio-go client. Each
// FetchRange is one ranged GET (Object.ReadAt issues exactly one Range
// request per call).
type minioRangeFetcher struct {
	client *minio.Client
	bucket string
}

func (f *minioRangeFetcher) Stat(ctx context.Context, key string) (int64, error) {
	info, err := f.client.StatObject(ctx, f.bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return 0, err
	}
	return info.Size, nil
}

func (f *minioRangeFetcher) FetchRange(ctx context.Context, key string, start, length int64) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	obj, err := f.client.GetObject(ctx, f.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = obj.Close() }()

	buf := make([]byte, length)
	n, err := obj.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// newS3RangeFetcher builds a rangeFetcher from the server's FileSettings.
// It is a variable so tests can substitute a fake backend. It returns an
// error when the S3 configuration is incomplete; the caller falls back to
// ReadFile in that case. Credentials are used only to sign requests and are
// never logged.
var newS3RangeFetcher = func(fs *model.FileSettings) (rangeFetcher, error) {
	client, err := buildS3Client(fs)
	if err != nil {
		return nil, err
	}
	bucket := strVal(fs.AmazonS3Bucket)
	if bucket == "" {
		return nil, errors.New("S3 bucket is not configured")
	}
	return &minioRangeFetcher{client: client, bucket: bucket}, nil
}

// buildS3Client mirrors the server S3 backend's client construction
// (s3store.go s3New, non-cloud path): static HMAC credentials with SigV4
// (SigV2 when the server is configured for it), the configured endpoint,
// SSL flag and region, and a transport with TLS 1.2 as the minimum.
func buildS3Client(fs *model.FileSettings) (*minio.Client, error) {
	endpoint := strVal(fs.AmazonS3Endpoint)
	if endpoint == "" {
		return nil, errors.New("S3 endpoint is not configured")
	}
	accessKey := strVal(fs.AmazonS3AccessKeyId)
	secretKey := strVal(fs.AmazonS3SecretAccessKey)
	if accessKey == "" || secretKey == "" {
		// No static credentials: the server would fall back to IAM
		// credential discovery, which the plugin does not attempt.
		// The caller falls back to ReadFile instead.
		return nil, errors.New("S3 access credentials are not configured")
	}

	var creds *credentials.Credentials
	if boolVal(fs.AmazonS3SignV2, false) {
		creds = credentials.NewStaticV2(accessKey, secretKey, "")
	} else {
		creds = credentials.NewStaticV4(accessKey, secretKey, "")
	}

	secure := boolVal(fs.AmazonS3SSL, false)
	tr, err := minio.DefaultTransport(secure)
	if err != nil {
		return nil, err
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12

	return minio.New(endpoint, &minio.Options{
		Creds:     creds,
		Secure:    secure,
		Region:    strVal(fs.AmazonS3Region),
		Transport: tr,
	})
}

// prefixedObjectKey replicates the server S3 backend's key construction
// (s3store.go prefixedPath, non-cloud path): the configured path prefix
// joined with the FileInfo path. The cloud (bifrost) encoding step does
// not apply to self-hosted servers.
func prefixedObjectKey(fs *model.FileSettings, infoPath string) string {
	return filepath.Join(strVal(fs.AmazonS3PathPrefix), infoPath)
}

// rangeReaderAt implements io.ReaderAt over a rangeFetcher with a 64 KiB
// block cache. Reads are served from cached blocks; a block is fetched
// once, on first use. It is not safe for concurrent use (archive/zip
// calls ReadAt sequentially). A fetch error is sticky: the first error is
// kept in err and every later ReadAt fails with it, so a transient storage
// failure cannot silently turn into a clean verdict.
type rangeReaderAt struct {
	fetcher rangeFetcher
	key     string
	size    int64
	cache   map[int64][]byte
	err     error
}

// newRangeReaderAt builds a reader for an object of known size and
// prefetches its tail block: archive/zip reads the central directory at
// the end of the file first, so this turns that parse into a cache hit
// instead of a round trip. A prefetch failure is sticky (see Err): the
// object cannot be inspected, and the hook fails the upload closed
// rather than treating it as clean.
func newRangeReaderAt(fetcher rangeFetcher, key string, size int64) *rangeReaderAt {
	r := &rangeReaderAt{fetcher: fetcher, key: key, size: size, cache: make(map[int64][]byte)}
	if size > 0 {
		if _, err := r.fetchBlock((size - 1) / rangeBlockSize); err != nil {
			r.err = err
		}
	}
	return r
}

// Err returns the first fetch error, if any.
func (r *rangeReaderAt) Err() error {
	return r.err
}

func (r *rangeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if off < 0 {
		return 0, errors.New("rangeReaderAt: negative offset")
	}
	if off >= r.size {
		return 0, io.EOF
	}
	if n := r.size - off; int64(len(p)) > n {
		p = p[:n]
	}
	read := 0
	for read < len(p) {
		blk := (off + int64(read)) / rangeBlockSize
		block, err := r.fetchBlock(blk)
		if err != nil {
			r.err = err
			return read, err
		}
		skip := (off + int64(read)) % rangeBlockSize
		if skip >= int64(len(block)) {
			// The cached block ends before this offset: the object is
			// shorter than its declared size.
			r.err = io.ErrUnexpectedEOF
			return read, r.err
		}
		read += copy(p[read:], block[skip:])
	}
	return read, nil
}

func (r *rangeReaderAt) fetchBlock(index int64) ([]byte, error) {
	if block, ok := r.cache[index]; ok {
		return block, nil
	}
	start := index * rangeBlockSize
	length := int64(rangeBlockSize)
	if r.size-start < length {
		length = r.size - start
	}
	if length <= 0 {
		return nil, io.EOF
	}
	block, err := r.fetcher.FetchRange(context.Background(), r.key, start, length)
	if err != nil {
		return nil, err
	}
	if len(block) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	// A short block before the tail means the object is shorter than its
	// declared size; a read running past the cached bytes surfaces this
	// as ErrUnexpectedEOF.
	r.cache[index] = block
	return block, nil
}

// tryS3RangeContent fetches inspection content for a closed upload stream
// from S3/GCS with ranged requests instead of downloading the whole file.
// It reports false when the S3 path is unavailable (wrong driver,
// incomplete config, or a failed fetch) so the caller can fall back to
// ReadFile.
func (p *Plugin) tryS3RangeContent(info *model.FileInfo, cfg filter.CheckConfig, maxFileSize int64) (inspectionContent, bool) {
	if p.API == nil {
		return inspectionContent{}, false
	}
	serverConfig := p.API.GetConfig()
	if serverConfig == nil {
		return inspectionContent{}, false
	}
	fs := serverConfig.FileSettings
	if fs.DriverName == nil || *fs.DriverName != "amazons3" {
		return inspectionContent{}, false
	}
	fetcher, err := newS3RangeFetcher(&fs)
	if err != nil {
		return inspectionContent{}, false
	}
	key := prefixedObjectKey(&fs, info.Path)
	ctx := context.Background()

	// Head: 512 bytes are enough to tell a ZIP (PK magic) from anything
	// else. The extension alone also identifies .zip files, but a renamed
	// archive needs the magic.
	head, err := fetcher.FetchRange(ctx, key, 0, 512)
	if err != nil || len(head) == 0 {
		return inspectionContent{}, false
	}
	isZip := filter.IsZipArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".zip")
	if isZip {
		if !cfg.InspectZipArchives && !cfg.BlockEncryptedArchives {
			return inspectionContent{content: head, readBytes: int64(len(head))}, true
		}
		// Resolve the true size: info.Size is -1 on GCS-backed storage.
		// A positive info.Size is the completed session's byte count and
		// is trusted; otherwise ask the object itself.
		size := info.Size
		if size <= 0 {
			size, err = fetcher.Stat(ctx, key)
			if err != nil || size <= 0 {
				return inspectionContent{}, false
			}
		}
		rr := newRangeReaderAt(fetcher, key, size)
		return inspectionContent{
			content:    head,
			zipReader:  rr,
			zipSize:    size,
			readBytes:  int64(len(head)),
			archiveErr: rr.Err,
		}, true
	}

	is7z := filter.Is7zArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".7z")
	if is7z && cfg.BlockEncryptedArchives {
		// Resolve the true size (same as the ZIP branch), then hand the
		// inspector a range reader: it reads the 32-byte signature
		// header and the tail header on demand, never the whole object.
		size := info.Size
		if size <= 0 {
			size, err = fetcher.Stat(ctx, key)
			if err != nil || size <= 0 {
				return inspectionContent{}, false
			}
		}
		rr := newRangeReaderAt(fetcher, key, size)
		return inspectionContent{
			content:      head,
			sevenZReader: rr,
			sevenZSize:   size,
			readBytes:    int64(len(head)),
			archiveErr:   rr.Err,
		}, true
	}

	// A RAR needs its header bytes for the encrypted-archive walk even
	// when deep inspection is off (same carve-out as the live path).
	isRar := filter.IsRarArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".rar")
	if !cfg.EnableDeepInspection && (!cfg.BlockEncryptedArchives || !isRar) {
		return inspectionContent{content: head, readBytes: int64(len(head))}, true
	}
	// Deep inspection keeps the 1 MiB window: OLE macro detection searches
	// for the _VBA_PROJECT name, which can sit past the first 512 bytes.
	content, err := fetcher.FetchRange(ctx, key, 0, maxContentInspectBytes)
	if err != nil {
		return inspectionContent{}, false
	}
	return inspectionContent{content: content, readBytes: int64(len(content))}, true
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func boolVal(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}
