package main

import (
	"strings"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost-file-blocker-ng/server/i18n"
	"github.com/pkg/errors"
)

// Configuration represents the settings configurable via the System Console.
type Configuration struct {
	EnableBlocker          bool   `json:"EnableBlocker"`
	FilterMode             string `json:"FilterMode"`
	EnableDeepInspection   bool   `json:"EnableDeepInspection"`
	BlockExecutables       bool   `json:"BlockExecutables"`
	BlockScripts           bool   `json:"BlockScripts"`
	BlockOfficeMacros      bool   `json:"BlockOfficeMacros"`
	BlockHTML              bool   `json:"BlockHTML"`
	BlockArchives          bool   `json:"BlockArchives"`
	InspectZipArchives     bool   `json:"InspectZipArchives"`
	BlockEncryptedArchives bool   `json:"BlockEncryptedArchives"`
	MaxZipEntries          int    `json:"MaxZipEntries"`
	BlockedExtensions      string `json:"BlockedExtensions"`
	AllowedExtensions      string `json:"AllowedExtensions"`
	AllowSystemAdmins      bool   `json:"AllowSystemAdmins"`
	ExemptChannelIDs       string `json:"ExemptChannelIDs"`
	CustomRejectMessage    string `json:"CustomRejectMessage"`
}

// Clone creates a shallow copy of the configuration.
func (c *Configuration) Clone() *Configuration {
	var clone = *c
	return &clone
}

// getConfiguration returns the current plugin configuration in a thread-safe manner.
func (p *Plugin) getConfiguration() *Configuration {
	p.configurationLock.RLock()
	defer p.configurationLock.RUnlock()

	if p.configuration == nil {
		return &Configuration{
			EnableBlocker:          true,
			FilterMode:             "blacklist",
			EnableDeepInspection:   false,
			BlockExecutables:       true,
			BlockScripts:           true,
			BlockOfficeMacros:      true,
			BlockHTML:              true,
			BlockArchives:          true,
			InspectZipArchives:     true,
			BlockEncryptedArchives: false,
			MaxZipEntries:          1000,
			BlockedExtensions:      "exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm, svg",
			AllowedExtensions:      "pdf, doc, docx, xls, xlsx, ppt, pptx, png, jpg, jpeg, gif, txt, zip",
			AllowSystemAdmins:      true,
			CustomRejectMessage:    "",
		}
	}

	return p.configuration
}

// setConfiguration replaces the active configuration in a thread-safe manner.
func (p *Plugin) setConfiguration(configuration *Configuration) {
	p.configurationLock.Lock()
	defer p.configurationLock.Unlock()

	p.configuration = configuration
}

// OnConfigurationChange is invoked when the System Console configuration changes.
func (p *Plugin) OnConfigurationChange() error {
	var configuration = new(Configuration)

	// Load the public configuration fields from the Mattermost server.
	if err := p.API.LoadPluginConfiguration(configuration); err != nil {
		return errors.Wrap(err, "failed to load plugin configuration")
	}

	p.setConfiguration(configuration)
	return nil
}

// BuildCheckConfig builds an optimized filter.CheckConfig from current settings.
func (p *Plugin) BuildCheckConfig() filter.CheckConfig {
	config := p.getConfiguration()

	mode := filter.ModeBlacklist
	if strings.EqualFold(config.FilterMode, string(filter.ModeWhitelist)) {
		mode = filter.ModeWhitelist
	}

	return filter.CheckConfig{
		Enabled:                config.EnableBlocker,
		Mode:                   mode,
		BlockedExtensions:      parseSet(config.BlockedExtensions),
		AllowedExtensions:      parseSet(config.AllowedExtensions),
		EnableDeepInspection:   config.EnableDeepInspection,
		InspectZipArchives:     config.InspectZipArchives,
		BlockEncryptedArchives: config.BlockEncryptedArchives,
		MaxZipEntries:          config.MaxZipEntries,
		Formats: filter.FormatChecks{
			Executable:  config.BlockExecutables,
			Script:      config.BlockScripts,
			OfficeMacro: config.BlockOfficeMacros,
			HTML:        config.BlockHTML,
			Archive:     config.BlockArchives,
		},
	}
}

// maxFileSize returns the server's MaxFileSize (the upload size limit), which
// the ZIP size cap and the decompression budget fall back to. It falls back
// to DefaultMaxFileSize when the server config is unavailable.
func (p *Plugin) maxFileSize() int64 {
	if p.API != nil {
		if cfg := p.API.GetConfig(); cfg != nil && cfg.FileSettings.MaxFileSize != nil && *cfg.FileSettings.MaxFileSize > 0 {
			return *cfg.FileSettings.MaxFileSize
		}
	}
	return filter.DefaultMaxFileSize
}

// GetExemptChannelIDs returns a set of exempt channel IDs.
func (p *Plugin) GetExemptChannelIDs() map[string]struct{} {
	return parseRawSet(p.getConfiguration().ExemptChannelIDs)
}

// FormatRejectMessage applies placeholders to the rejection message, falling back to i18n default if empty.
func FormatRejectMessage(template, filename, ext, reason string, locale ...string) string {
	msg := strings.TrimSpace(template)
	if msg == "" {
		loc := "en"
		if len(locale) > 0 && locale[0] != "" {
			loc = locale[0]
		}
		msg = i18n.T(loc, "msg.default_reject")
	}

	msg = strings.ReplaceAll(msg, "{{filename}}", filename)
	msg = strings.ReplaceAll(msg, "{{extension}}", ext)
	msg = strings.ReplaceAll(msg, "{{reason}}", reason)
	return msg
}

func parseSet(commaSeparated string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, item := range strings.Split(commaSeparated, ",") {
		clean := filter.NormalizeExtension(item)
		if clean != "" {
			set[clean] = struct{}{}
		}
	}
	return set
}

func parseRawSet(commaSeparated string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, item := range strings.Split(commaSeparated, ",") {
		clean := strings.TrimSpace(item)
		if clean != "" {
			set[clean] = struct{}{}
		}
	}
	return set
}
