package main

import (
	"bytes"
	"io"
	"path/filepath"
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

// FileWillBeUploaded is called after a file is uploaded, but before it is committed to storage.
// To reject the upload, return a non-empty string.
// To allow the upload unchanged, return nil, "".
func (p *Plugin) FileWillBeUploaded(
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

	// 3. Per-channel extension rule (spec §4 step 4): a channel rule replaces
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

	// 4. Read file content, but only when a content check is enabled.
	// Extension-only mode never touches the stream: no bytes are read and
	// no ReadFile fallback runs. The stream may be empty even for a
	// non-empty file: on the upload-session path the server closes the file
	// before the hook runs, so the hook gets a closed reader. In that case
	// fetch the stored bytes through the API; if that fails too, fail closed
	// instead of treating the file as clean.
	needsContent := cfg.EnableDeepInspection || cfg.InspectZipArchives
	var content, zipBuffer []byte
	var tooLargeZip bool
	var readBytes int64
	var maxFileSize int64
	if needsContent {
		maxFileSize = p.maxFileSize()
		content, zipBuffer, tooLargeZip, readBytes = readInspectionContent(file, info, cfg, maxFileSize)
		if readBytes == 0 {
			if p.API != nil {
				if data, appErr := p.API.ReadFile(info.Path); appErr == nil && len(data) > 0 {
					content, zipBuffer, tooLargeZip, readBytes = splitInspectionContent(data, info, cfg, maxFileSize)
				}
			}
		}
	}

	// An archive larger than the server's MaxFileSize is rejected, not
	// silently passed. Bulk-import session uploads (ChannelId empty) are out
	// of scope: they are not message attachments, so they are allowed
	// through.
	if tooLargeZip && info.ChannelId != "" {
		return nil, FormatRejectMessage(
			config.CustomRejectMessage,
			info.Name,
			filepath.Ext(info.Name),
			i18n.T(userLocale, "reason.zip_too_large"),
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
	if needsContent && readBytes == 0 && info.Size != 0 && info.ChannelId != "" {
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

	// Prepare ZIP inspector if archive inspection is enabled
	var zipInspector func(isBlocked func(string) bool) filter.ZipInspectResult
	if len(zipBuffer) > 0 {
		zipInspector = func(isBlocked func(string) bool) filter.ZipInspectResult {
			reader := bytes.NewReader(zipBuffer)
			return filter.InspectZipContent(reader, int64(len(zipBuffer)), isBlocked, filter.ZipInspectConfig{
				Formats: cfg.Formats,
				Budget:  maxFileSize,
			})
		}
	}

	// 5. Validate file against policies
	result := filter.ValidateFile(info.Name, content, cfg, zipInspector)
	if result.Allowed {
		return nil, ""
	}

	// 6. Localize rejection reason
	localizedReason := result.Reason
	if result.ReasonKey != "" {
		localizedReason = i18n.T(userLocale, result.ReasonKey, result.ReasonArgs)
	}

	// 7. File is rejected: Audit logging. A zip bomb carries its numbers
	// in the log entry as well.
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

	// 8. A zip bomb gets its own distinct rejection message, separate from
	// the general rejection message (custom template or localized default).
	if result.ZipBomb {
		return nil, localizedReason
	}

	// 9. Format user rejection message (falls back to localized default if CustomRejectMessage is empty)
	rejectMsg := FormatRejectMessage(
		config.CustomRejectMessage,
		info.Name,
		filepath.Ext(info.Name),
		localizedReason,
		userLocale,
	)

	return nil, rejectMsg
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

// readInspectionContent reads the upload stream for inspection. It returns
// the bytes ValidateFile should sniff (content) and, for archives within the
// size cap, the full archive bytes (zipBuffer). An archive is recognised by
// its PK magic or a case-insensitive .zip extension. readBytes counts the
// bytes actually read from the stream; it is the only size signal the hook
// trusts (info.Size is unreliable on GCS-backed storage).
// tooLargeZip is set when the file is an archive larger than maxFileSize.
func readInspectionContent(file io.Reader, info *model.FileInfo, cfg filter.CheckConfig, maxFileSize int64) (content, zipBuffer []byte, tooLargeZip bool, readBytes int64) {
	// Extension-only mode: no content check is enabled, so the stream is
	// not read at all.
	if !cfg.EnableDeepInspection && !cfg.InspectZipArchives {
		return nil, nil, false, 0
	}
	if file == nil {
		return nil, nil, false, 0
	}

	head := make([]byte, 512)
	n, _ := io.ReadFull(file, head)
	head = head[:n]
	readBytes = int64(n)
	if len(head) == 0 {
		return nil, nil, false, 0
	}

	isZip := filter.IsZipArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".zip")
	if isZip {
		if !cfg.InspectZipArchives {
			// Archive inspection is off: nothing will look at these bytes.
			return nil, nil, false, readBytes
		}
		cap := maxFileSize
		if cap <= 0 {
			cap = filter.DefaultMaxFileSize
		}
		buf := bytes.NewBuffer(head)
		// Read one byte past the cap: if it arrives, the archive is over
		// the server's MaxFileSize and is rejected rather than inspected
		// truncated (a truncated archive has no central directory to read).
		written, _ := io.CopyN(buf, file, cap+1-int64(len(head)))
		readBytes += written
		if int64(buf.Len()) > cap {
			return head, nil, true, readBytes
		}
		zipBuffer = buf.Bytes()
		// Deep inspection of an archive only sees its 512-byte header; the
		// entries are checked by the ZIP inspector, not by raw-byte scanning.
		content = zipBuffer
		if len(content) > 512 {
			content = content[:512]
		}
		return content, zipBuffer, false, readBytes
	}

	if !cfg.EnableDeepInspection {
		// No content check applies to this file: do not read further.
		return nil, nil, false, readBytes
	}

	// Not an archive: keep up to 1 MiB for content sniffing.
	buf := bytes.NewBuffer(head)
	written, _ := io.CopyN(buf, file, maxContentInspectBytes-int64(len(head)))
	readBytes += written
	return buf.Bytes(), nil, false, readBytes
}

// splitInspectionContent is the in-memory counterpart of
// readInspectionContent, used for the ReadFile fallback: it applies the same
// archive detection and size caps to bytes already fetched from storage.
// readBytes is len(data): the actually-read byte count.
func splitInspectionContent(data []byte, info *model.FileInfo, cfg filter.CheckConfig, maxFileSize int64) (content, zipBuffer []byte, tooLargeZip bool, readBytes int64) {
	if len(data) == 0 {
		return nil, nil, false, 0
	}
	readBytes = int64(len(data))

	head := data
	if len(head) > 512 {
		head = head[:512]
	}

	isZip := filter.IsZipArchive(head) || strings.EqualFold(filepath.Ext(info.Name), ".zip")
	if isZip {
		if !cfg.InspectZipArchives {
			return nil, nil, false, readBytes
		}
		cap := maxFileSize
		if cap <= 0 {
			cap = filter.DefaultMaxFileSize
		}
		if int64(len(data)) > cap {
			return head, nil, true, readBytes
		}
		zipBuffer = data
		content = zipBuffer
		if len(content) > 512 {
			content = content[:512]
		}
		return content, zipBuffer, false, readBytes
	}

	if !cfg.EnableDeepInspection {
		return nil, nil, false, readBytes
	}

	content = data
	if len(content) > maxContentInspectBytes {
		content = content[:maxContentInspectBytes]
	}
	return content, nil, false, readBytes
}
