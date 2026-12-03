package main

import (
	"testing"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/stretchr/testify/assert"
)

func TestFormatRejectMessage(t *testing.T) {
	template := "File {{filename}} (ext: {{extension}}) blocked! Reason: {{reason}}"
	result := FormatRejectMessage(template, "malware.exe", ".exe", "Dangerous executable")
	assert.Equal(t, "File malware.exe (ext: .exe) blocked! Reason: Dangerous executable", result)

	// Fallback when empty with Traditional Chinese
	zhResult := FormatRejectMessage("", "test.bat", ".bat", "Blocked", "zh-TW")
	assert.Contains(t, zhResult, "系統資安政策禁止上傳")

	// Fallback when empty with English
	enResult := FormatRejectMessage("", "test.bat", ".bat", "Blocked", "en")
	assert.Contains(t, enResult, "Security policy prohibits this file type")
}

func TestBuildCheckConfig(t *testing.T) {
	p := &Plugin{}
	p.setConfiguration(&Configuration{
		EnableBlocker:          true,
		FilterMode:             "blacklist",
		BlockedExtensions:      "exe, bat, sh",
		EnableDeepInspection:   true,
		BlockExecutables:       true,
		BlockScripts:           true,
		BlockOfficeMacros:      true,
		BlockHTML:              true,
		BlockArchives:          true,
		InspectZipArchives:     true,
		BlockEncryptedArchives: true,
	})

	cfg := p.BuildCheckConfig()
	assert.True(t, cfg.Enabled)
	assert.Equal(t, filter.ModeBlacklist, cfg.Mode)
	assert.Contains(t, cfg.BlockedExtensions, "exe")
	assert.Contains(t, cfg.BlockedExtensions, "bat")
	assert.Contains(t, cfg.BlockedExtensions, "sh")
	assert.True(t, cfg.EnableDeepInspection)
	assert.True(t, cfg.Formats.Executable)
	assert.True(t, cfg.Formats.Script)
	assert.True(t, cfg.Formats.OfficeMacro)
	assert.True(t, cfg.Formats.HTML)
	assert.True(t, cfg.Formats.Archive)
	assert.True(t, cfg.InspectZipArchives)
	assert.True(t, cfg.BlockEncryptedArchives)
}

func TestDefaultConfiguration(t *testing.T) {
	// v2 defaults: smart detection off, and msi/iso/img are no longer
	// in the default denylist (svg was added back 2026-12-03).
	p := &Plugin{}
	cfg := p.getConfiguration()
	assert.True(t, cfg.EnableBlocker)
	assert.False(t, cfg.EnableDeepInspection)
	assert.True(t, cfg.BlockExecutables)
	assert.True(t, cfg.BlockScripts)
	assert.True(t, cfg.BlockOfficeMacros)
	assert.True(t, cfg.BlockHTML)
	assert.True(t, cfg.BlockArchives)
	assert.True(t, cfg.InspectZipArchives)
	assert.False(t, cfg.BlockEncryptedArchives, "the encrypted-archive toggle defaults to off")

	denied := p.BuildCheckConfig().BlockedExtensions
	for _, ext := range []string{"msi", "iso", "img"} {
		_, blocked := denied[ext]
		assert.False(t, blocked, "extension %s must not be in the default denylist", ext)
	}
	for _, ext := range []string{"exe", "bat", "html", "docm", "jar", "chm", "svg"} {
		_, blocked := denied[ext]
		assert.True(t, blocked, "extension %s must stay in the default denylist", ext)
	}
}
