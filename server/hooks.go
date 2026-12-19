package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost-file-blocker-ng/server/i18n"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
)

const (
	// maxContentInspectBytes bounds how much of a regular upload is kept in
	// memory for content sniffing. Magic is positional at offset 0 and the
	// script/HTML scans only look at the first 512 bytes, so anything past
	// this cap cannot change a decision.
	maxContentInspectBytes = 1 << 20
)

// inspectionContent is what the hook gathered for ValidateFile: the bytes
// for deep inspection (content), and, for archives, a ReaderAt source for
// the archive inspector (zipReader + zipSize for a ZIP, sevenZReader +
// sevenZSize for a 7z). The readers are never the live upload stream:
// archives are spooled to a temp file, fetched from storage by range, or
// already in memory from the ReadFile fallback. The hook never writes to
// the plugin output writer, so the server keeps the original stored file
// untouched.
type inspectionContent struct {
	// content is the bytes deep inspection sniffs: up to 1 MiB of a
	// regular file, or the 512-byte header of an archive.
	content []byte
	// zipReader is the archive source for the ZIP inspector, nil unless
	// the file is a ZIP and archive inspection is enabled.
	zipReader io.ReaderAt
	// zipSize is the archive's actually-read byte count, never an
	// untrusted FileInfo.Size.
	zipSize int64
	// sevenZReader is the archive source for the 7z encryption check,
	// nil unless the file is a 7z and the encrypted-archive toggle is
	// on. Like zipReader it is never the live upload stream.
	sevenZReader io.ReaderAt
	// sevenZSize is the archive's actually-read byte count, never an
	// untrusted FileInfo.Size.
	sevenZSize int64
	// tooLargeArchive is set when the archive really delivered more
	// than the server's MaxFileSize. tooLargeReasonKey names the
	// message: ZIP archives use reason.zip_too_large, 7z archives use
	// reason.archive_too_large (a 7z over the cap cannot have its tail
	// header verified, so it fails closed like a ZIP).
	tooLargeArchive   bool
	tooLargeReasonKey string
	// readBytes counts the bytes actually read for inspection; it is the
	// only size signal the hook trusts (info.Size is unreliable on
	// GCS-backed storage).
	readBytes int64
	// cleanup releases the archive reader's backing resource (temp file),
	// if any. The caller defers it until ValidateFile has run.
	cleanup func()
	// archiveErr reports a sticky read error from the archive reader's
	// backing source (ranged S3 reads), if any. A non-nil error means the
	// inspection is untrustworthy and the upload must fail closed.
	archiveErr func() error
}

// FileWillBeUploaded is called after a file is uploaded, but before it is committed to storage.
// To reject the upload, return a non-empty string.
// To allow the upload unchanged, return nil, "".
//
// A panic anywhere in the check (for example a crafted archive hitting a
// parser bug) must never kill the plugin process: Mattermost restarts a
// crashed plugin only a few times before deactivating it, after which
// uploads pass unchecked. Recover here, log the stack, and reject this
// one upload instead (fail closed).
func (p *Plugin) FileWillBeUploaded(
	c *plugin.Context,
	info *model.FileInfo,
	file io.Reader,
	output io.Writer,
) (result *model.FileInfo, rejection string) {
	defer func() {
		if r := recover(); r != nil {
			if p.API != nil {
				p.API.LogError("File Blocker NG recovered from a panic while checking an upload; the upload was rejected",
					"panic", fmt.Sprintf("%v", r),
					"stack", string(debug.Stack()),
				)
			}
			result = nil
			rejection = i18n.T(p.localeForInfo(info), "reason.internal_error")
		}
	}()
	return p.fileWillBeUploaded(c, info, file, output)
}

// localeForInfo resolves the uploader's locale for an error message. It is
// used on the panic path, so it must not panic itself: any failure falls
// back to English.
func (p *Plugin) localeForInfo(info *model.FileInfo) (locale string) {
	locale = "en"
	defer func() {
		if recover() != nil {
			locale = "en"
		}
	}()
	if info != nil && info.CreatorId != "" {
		locale = p.userLocale(info.CreatorId)
	}
	return locale
}

func (p *Plugin) fileWillBeUploaded(
	c *plugin.Context,
	info *model.FileInfo,
	file io.Reader,
	output io.Writer,
) (*model.FileInfo, string) {
	if info == nil {
		return nil, ""
	}

	cfg := p.BuildCheckConfig()
	if !cfg.Enabled {
		return nil, ""
	}

	config := p.getConfiguration()

	// 1. Check System Admin exemption
	if config.AllowSystemAdmins && info.CreatorId != "" {
		user, appErr := p.API.GetUser(info.CreatorId)
		if appErr == nil && user != nil && user.IsInRole(model.SystemAdminRoleId) {
			p.API.LogDebug("User is System Administrator, bypassing file blocker",
				"user_id", info.CreatorId,
				"filename", info.Name,
			)
			return nil, ""
		}
	}

	// 2. Check Channel exemption
	if info.ChannelId != "" {
		exemptChannels := p.GetExemptChannelIDs()
		if _, isExempt := exemptChannels[info.ChannelId]; isExempt {
			p.API.LogDebug("Channel is exempt from file blocker",
				"channel_id", info.ChannelId,
				"filename", info.Name,
			)
			return nil, ""
		}
	}

	// 3. Per-channel extension rule (spec §4 step 3): a channel rule replaces
	// only the extension check — mode and list — for this channel. Every
	// other enabled check (smart format, ZIP inner inspection, zip bomb)
	// still runs under the global toggles. Channels without a rule, and
	// bulk-import uploads with no ChannelId, keep the global rules.
	if rule, ok := p.channelRuleFor(info.ChannelId); ok {
		cfg.Mode = rule.Mode
		if rule.Mode == filter.ModeWhitelist {
			cfg.AllowedExtensions = rule.Extensions
		} else {
			cfg.BlockedExtensions = rule.Extensions
		}
	}

	userLocale := p.userLocale(info.CreatorId)

	// Short-circuit: the filename-extension verdict needs no bytes at
	// all, so it runs before the stream is touched. A blocked name is
	// rejected here with 0 bytes read and no call to storage. This uses
	// the same helper as ValidateFile step 1, so the two cannot drift.
	if extResult := filter.CheckExtension(info.Name, cfg); extResult != nil {
		return nil, p.rejectWithResult(info, *extResult, userLocale, config)
	}

	// Short-circuit: a macro-format extension is blocked by the macro
	// checkbox without reading any bytes, same as the extension verdict
	// above. This uses the same helper as ValidateFile step 1b, so the
	// two cannot drift.
	if macroResult := filter.CheckMacroExtension(info.Name, cfg); macroResult != nil {
		return nil, p.rejectWithResult(info, *macroResult, userLocale, config)
	}

	// 4. Read file content, but only when a content check is enabled.
	// Extension-only mode never touches the stream: no bytes are read and
	// no ReadFile fallback runs. The stream may be empty even for a
	// non-empty file: on the upload-session path the server closes the file
	// before the hook runs, so the hook gets a closed reader. In that case
	// fetch the stored bytes by S3 range (or the API fallback); if that
	// fails too, fail closed instead of treating the file as clean.
	needsContent := cfg.EnableDeepInspection || cfg.InspectZipArchives || cfg.BlockEncryptedArchives
	var ic inspectionContent
	var maxFileSize int64
	if needsContent {
		maxFileSize = p.maxFileSize()
		ic = readInspectionContent(file, info, cfg, maxFileSize)
		if ic.readBytes == 0 && p.API != nil {
			if s3ic, ok := p.tryS3RangeContent(info, cfg, maxFileSize); ok {
				ic = s3ic
			} else if data, appErr := p.API.ReadFile(info.Path); appErr == nil && len(data) > 0 {
				ic = splitInspectionContent(data, info, cfg, maxFileSize)
			}
		}
		if ic.cleanup != nil {
			defer ic.cleanup()
		}
	}

	// An archive larger than the server's MaxFileSize is rejected, not
	// silently passed. Bulk-import session uploads (ChannelId empty) are out
	// of scope: they are not message attachments, so they are allowed
	// through.
	if ic.tooLargeArchive && info.ChannelId != "" {
		reasonKey := ic.tooLargeReasonKey
		if reasonKey == "" {
			reasonKey = "reason.zip_too_large"
		}
		return nil, FormatRejectMessage(
			config.CustomRejectMessage,
			info.Name,
			filepath.Ext(info.Name),
			i18n.T(userLocale, reasonKey),
			userLocale,
		)
	}

	// A file whose contents cannot be read at all is rejected. The file is
	// known to be non-empty when info.Size > 0; a Size of 0 means the file
	// is genuinely empty. Size <= 0 is unknown (on GCS-backed storage it is
	// always -1), and unknown is treated as non-empty: fail closed.
	// Bulk-import session uploads (ChannelId empty) are out of scope and
	// allowed through: their bytes live at info.Path + ".tmp" during the
	// hook, not at info.Path, so the ReadFile fallback cannot see them, and
	// they are not message attachments in any case.
	if needsContent && ic.readBytes == 0 && info.Size != 0 && info.ChannelId != "" {
		if p.API != nil {
			p.API.LogError("File upload rejected: contents unavailable for inspection",
				"filename", info.Name,
				"file_id", info.Id,
				"size", info.Size,
			)
		}
		return nil, FormatRejectMessage(
			config.CustomRejectMessage,
			info.Name,
			filepath.Ext(info.Name),
			i18n.T(userLocale, "reason.inspection_failed"),
			userLocale,
		)
	}

	// Prepare archive inspector if archive inspection is enabled: ZIP
	// content inspection for a ZIP, 7z encryption detection for a 7z.
	// With ZIP inspection off but the encrypted toggle on, the ZIP
	// inspector runs in encrypted-only mode (central-directory flags,
	// nothing else).
	var archiveInspector func(isBlocked func(string) bool) filter.ZipInspectResult
	if ic.zipReader != nil {
		archiveInspector = func(isBlocked func(string) bool) filter.ZipInspectResult {
			return filter.InspectZipContent(ic.zipReader, ic.zipSize, isBlocked, filter.ZipInspectConfig{
				Formats:        cfg.Formats,
				Budget:         maxFileSize,
				MaxEntries:     cfg.MaxZipEntries,
				BlockEncrypted: cfg.BlockEncryptedArchives,
				EncryptedOnly:  !cfg.InspectZipArchives,
			})
		}
	}
	if ic.sevenZReader != nil {
		archiveInspector = func(isBlocked func(string) bool) filter.ZipInspectResult {
			return filter.Inspect7zEncryption(ic.sevenZReader, ic.sevenZSize)
		}
	}

	// 5. Validate file against policies
	result := filter.ValidateFile(info.Name, ic.content, cfg, archiveInspector)
	if result.Allowed {
		// A ranged S3 read that failed mid-inspection leaves the verdict
		// untrustworthy: fail closed instead of treating the file as
		// clean. Bulk imports are out of scope, as with the other
		// fail-closed rules.
		if ic.archiveErr != nil && ic.archiveErr() != nil && info.ChannelId != "" {
			if p.API != nil {
				p.API.LogError("File upload rejected: ranged storage read failed during inspection",
					"filename", info.Name,
					"file_id", info.Id,
					"size", info.Size,
				)
			}
			return nil, FormatRejectMessage(
				config.CustomRejectMessage,
				info.Name,
				filepath.Ext(info.Name),
				i18n.T(userLocale, "reason.inspection_failed"),
				userLocale,
			)
		}
		return nil, ""
	}

	return nil, p.rejectWithResult(info, result, userLocale, config)
}

// rejectWithResult logs and formats a rejection for a CheckResult: the
// shared tail for the short-circuit extension rejection and the full
// ValidateFile rejection. A zip bomb keeps its own distinct message,
// separate from the general rejection message (custom template or
// localized default). An encrypted archive does too: the message names
// the specific reason the file was blocked.
func (p *Plugin) rejectWithResult(info *model.FileInfo, result filter.CheckResult, userLocale string, config *Configuration) string {
	localizedReason := result.Reason
	if result.ReasonKey != "" {
		localizedReason = i18n.T(userLocale, result.ReasonKey, result.ReasonArgs)
	}

	logArgs := []interface{}{
		"filename", info.Name,
		"mime_type", info.MimeType,
		"creator_id", info.CreatorId,
		"channel_id", info.ChannelId,
		"violation", result.Violation,
		"reason", localizedReason,
	}
	if result.ZipBomb {
		logArgs = append(logArgs,
			"zip_bomb_total", result.ZipBombTotal,
			"zip_bomb_ratio", result.ZipBombRatio,
		)
	}
	p.API.LogWarn("File upload blocked by security policy", logArgs...)

	if result.ZipBomb || result.EncryptedArchive {
		return localizedReason
	}

	return FormatRejectMessage(
		config.CustomRejectMessage,
		info.Name,
		filepath.Ext(info.Name),
		localizedReason,
		userLocale,
	)
}

// userLocale resolves the uploader's locale, falling back to English when
// the user cannot be looked up.
func (p *Plugin) userLocale(userID string) string {
	if userID == "" || p.API == nil {
		return "en"
	}
	if user, appErr := p.API.GetUser(userID); appErr == nil && user != nil && user.Locale != "" {
		return user.Locale
	}
	return "en"
}

// readInspectionContent reads the upload stream for inspection. An archive
// is recognised by its magic (PK for ZIP, 7z signature) or a
// case-insensitive .zip / .7z extension.
// readBytes counts the bytes actually read from the stream; it is the only
// size signal the hook trusts (info.Size is unreliable on GCS-backed
// storage). tooLargeArchive is set when the file is an archive larger than
// maxFileSize.
func readInspectionContent(file io.Reader, info *model.FileInfo, cfg filter.CheckConfig, maxFileSize int64) inspectionContent {
	// Extension-only mode: no content check is enabled, so the stream is
	// not read at all.
	if !cfg.EnableDeepInspection && !cfg.InspectZipArchives && !cfg.BlockEncryptedArchives {
		return inspectionContent{}
	}
	if file == nil {
		return inspectionContent{}
	}

	head := make([]byte, 512)
	n, _ := io.ReadFull(file, head)
	head = head[:n]
	readBytes := int64(n)
	if len(head) == 0 {
		return inspectionContent{}
	}

	isZip := filter.IsZipArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".zip")
	if isZip {
		if !cfg.InspectZipArchives && !cfg.BlockEncryptedArchives {
			// Archive inspection is off: nothing will look at these bytes.
			return inspectionContent{readBytes: readBytes}
		}
		cap := maxFileSize
		if cap <= 0 {
			cap = filter.DefaultMaxFileSize
		}
		tmp, written, tooLarge, err := spoolArchiveToTemp(file, head, cap, "mm-zip-*")
		if err != nil {
			// Temp file unavailable (disk full, no tmp dir): fall back
			// to buffering in memory, still bounded by the cap.
			buf := bytes.NewBuffer(head)
			rest, _ := io.CopyN(buf, file, cap+1-int64(len(head)))
			readBytes += rest
			if int64(buf.Len()) > cap {
				return inspectionContent{content: head, tooLargeArchive: true, tooLargeReasonKey: "reason.zip_too_large", readBytes: readBytes}
			}
			data := buf.Bytes()
			content := data
			if len(content) > 512 {
				content = content[:512]
			}
			return inspectionContent{content: content, zipReader: bytes.NewReader(data), zipSize: int64(len(data)), readBytes: readBytes}
		}
		if tooLarge {
			return inspectionContent{content: head, tooLargeArchive: true, tooLargeReasonKey: "reason.zip_too_large", readBytes: written}
		}
		// Deep inspection of an archive only sees its 512-byte header; the
		// entries are checked by the ZIP inspector, not by raw-byte scanning.
		return inspectionContent{
			content:   head,
			zipReader: tmp,
			zipSize:   written,
			readBytes: written,
			cleanup: func() {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
			},
		}
	}

	is7z := filter.Is7zArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".7z")
	if is7z && cfg.BlockEncryptedArchives {
		// A 7z carries its header at the end of the file, so the tail
		// must be readable: spool the stream to a temp file exactly
		// like a ZIP, bounded by the server's MaxFileSize.
		cap := maxFileSize
		if cap <= 0 {
			cap = filter.DefaultMaxFileSize
		}
		tmp, written, tooLarge, err := spoolArchiveToTemp(file, head, cap, "mm-7z-*")
		if err != nil {
			// Temp file unavailable: fall back to buffering in memory,
			// still bounded by the cap (same shape as the ZIP branch).
			buf := bytes.NewBuffer(head)
			rest, _ := io.CopyN(buf, file, cap+1-int64(len(head)))
			readBytes += rest
			if int64(buf.Len()) > cap {
				return inspectionContent{content: head, tooLargeArchive: true, tooLargeReasonKey: "reason.archive_too_large", readBytes: readBytes}
			}
			data := buf.Bytes()
			content := data
			if len(content) > 512 {
				content = content[:512]
			}
			return inspectionContent{content: content, sevenZReader: bytes.NewReader(data), sevenZSize: int64(len(data)), readBytes: readBytes}
		}
		if tooLarge {
			return inspectionContent{content: head, tooLargeArchive: true, tooLargeReasonKey: "reason.archive_too_large", readBytes: written}
		}
		// Deep inspection of an archive only sees its 512-byte header;
		// the header bytes are checked by the 7z inspector, not by
		// raw-byte scanning.
		return inspectionContent{
			content:      head,
			sevenZReader: tmp,
			sevenZSize:   written,
			readBytes:    written,
			cleanup: func() {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
			},
		}
	}

	// A RAR needs its header bytes for the encrypted-archive walk even
	// when deep inspection is off: the walk reads the headers at the
	// start of the file, so the 1 MiB window below is enough for small
	// archives.
	isRar := filter.IsRarArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".rar")
	if !cfg.EnableDeepInspection && (!cfg.BlockEncryptedArchives || !isRar) {
		// No content check applies to this file: do not read further.
		return inspectionContent{readBytes: readBytes}
	}

	// Not an archive: keep up to 1 MiB for content sniffing.
	buf := bytes.NewBuffer(head)
	written, _ := io.CopyN(buf, file, maxContentInspectBytes-int64(len(head)))
	readBytes += written
	return inspectionContent{content: buf.Bytes(), readBytes: readBytes}
}

// spoolArchiveToTemp streams the rest of an archive from the live upload
// stream into a temp file, bounded by cap bytes total (head already read).
// It returns the temp file as an io.ReaderAt, the total bytes written, and
// whether the stream delivered more than cap bytes. tooLarge means the
// archive is over the server's MaxFileSize: the temp file is removed and
// the archive must be rejected, not inspected truncated (a truncated
// archive has no central directory — or, for 7z, no tail header — to read).
// pattern is the temp-file name pattern ("mm-zip-*" or "mm-7z-*").
func spoolArchiveToTemp(file io.Reader, head []byte, cap int64, pattern string) (tmp *os.File, written int64, tooLarge bool, err error) {
	tmp, err = os.CreateTemp("", pattern)
	if err != nil {
		return nil, 0, false, err
	}
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}
	if _, err := tmp.Write(head); err != nil {
		cleanup()
		return nil, 0, false, err
	}
	written = int64(len(head))
	// Read one byte past the cap: if it arrives, the archive is over the cap.
	rest, err := io.CopyN(tmp, file, cap+1-written)
	written += rest
	if err != nil && !errors.Is(err, io.EOF) {
		cleanup()
		return nil, 0, false, err
	}
	if written > cap {
		cleanup()
		return nil, written, true, nil
	}
	return tmp, written, false, nil
}

// splitInspectionContent is the in-memory counterpart of
// readInspectionContent, used for the ReadFile fallback: it applies the same
// archive detection and size caps to bytes already fetched from storage.
// readBytes is len(data): the actually-read byte count.
func splitInspectionContent(data []byte, info *model.FileInfo, cfg filter.CheckConfig, maxFileSize int64) inspectionContent {
	if len(data) == 0 {
		return inspectionContent{}
	}
	readBytes := int64(len(data))

	head := data
	if len(head) > 512 {
		head = head[:512]
	}

	isZip := filter.IsZipArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".zip")
	if isZip {
		if !cfg.InspectZipArchives && !cfg.BlockEncryptedArchives {
			return inspectionContent{readBytes: readBytes}
		}
		cap := maxFileSize
		if cap <= 0 {
			cap = filter.DefaultMaxFileSize
		}
		if int64(len(data)) > cap {
			return inspectionContent{content: head, tooLargeArchive: true, tooLargeReasonKey: "reason.zip_too_large", readBytes: readBytes}
		}
		content := data
		if len(content) > 512 {
			content = content[:512]
		}
		return inspectionContent{content: content, zipReader: bytes.NewReader(data), zipSize: int64(len(data)), readBytes: readBytes}
	}

	is7z := filter.Is7zArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".7z")
	if is7z && cfg.BlockEncryptedArchives {
		cap := maxFileSize
		if cap <= 0 {
			cap = filter.DefaultMaxFileSize
		}
		if int64(len(data)) > cap {
			return inspectionContent{content: head, tooLargeArchive: true, tooLargeReasonKey: "reason.archive_too_large", readBytes: readBytes}
		}
		content := data
		if len(content) > 512 {
			content = content[:512]
		}
		return inspectionContent{content: content, sevenZReader: bytes.NewReader(data), sevenZSize: int64(len(data)), readBytes: readBytes}
	}

	// A RAR needs its header bytes for the encrypted-archive walk even
	// when deep inspection is off (same carve-out as the live path).
	isRar := filter.IsRarArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".rar")
	if !cfg.EnableDeepInspection && (!cfg.BlockEncryptedArchives || !isRar) {
		return inspectionContent{readBytes: readBytes}
	}

	content := data
	if len(content) > maxContentInspectBytes {
		content = content[:maxContentInspectBytes]
	}
	return inspectionContent{content: content, readBytes: readBytes}
}
