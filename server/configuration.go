package main

import (
	"encoding/json"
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
	ChannelRules           string `json:"ChannelRules"`
	AllowSystemAdmins      bool   `json:"AllowSystemAdmins"`
	ExemptChannelIDs       string `json:"ExemptChannelIDs"`
	CustomRejectMessage    string `json:"CustomRejectMessage"`
}

// ChannelRule is one channel's own extension rule. It replaces the global
// mode and extension list for that channel only; every other check still
// runs under the global toggles. Name is a display-only label from the
// "name" field, so an admin can tell channels apart without reading the
// bare channel ID; it never affects matching or validation.
type ChannelRule struct {
	Mode       filter.FilterMode
	Extensions map[string]struct{}
	Name       string
}

// channelRuleJSON is the wire shape of one channel rule in ChannelRules.
// Unknown fields are ignored, so new fields stay compatible. The optional
// "name" field is kept as a display label only and never validated.
type channelRuleJSON struct {
	Mode       *string  `json:"mode"`
	Extensions []string `json:"extensions"`
	Name       *string  `json:"name"`
}

// Clone creates a shallow copy of the configuration.
func (c *Configuration) Clone() *Configuration {
	var clone = *c
	return &clone
}

// defaultBlockedExtensions and defaultAllowedExtensions are the
// built-in extension lists. They apply whenever the stored setting is
// empty: the server only merges manifest defaults from the top-level
// settings list, never from sections, so an unset or never-saved list
// reaches the plugin as "". An empty list therefore means "not
// configured", never "block nothing" or "allow nothing" — otherwise a
// missing save silently turns the extension check off.
const defaultBlockedExtensions = "exe, bat, cmd, sh, bash, ps1, psm1, dll, com, vbs, js, hta, scr, pif, reg, lnk, html, htm, docm, xlsm, pptm, jar, url, chm, svg"
const defaultAllowedExtensions = "pdf, doc, docx, xls, xlsx, ppt, pptx, png, jpg, jpeg, gif, txt, zip"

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
			BlockedExtensions:      defaultBlockedExtensions,
			AllowedExtensions:      defaultAllowedExtensions,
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

	// The server never applies manifest defaults for settings that live
	// in sections, so an unset or never-saved list arrives as "". Fill
	// it from the built-in default, and say so in the log: an empty
	// denylist would otherwise silently block nothing. FilterMode
	// defaults to blacklist the same way (BuildCheckConfig already
	// treats anything non-whitelist as blacklist).
	if configuration.BlockedExtensions == "" {
		configuration.BlockedExtensions = defaultBlockedExtensions
		if p.API != nil {
			p.API.LogWarn("BlockedExtensions is empty, using the built-in default denylist")
		}
	}
	if configuration.AllowedExtensions == "" {
		configuration.AllowedExtensions = defaultAllowedExtensions
		if p.API != nil {
			p.API.LogWarn("AllowedExtensions is empty, using the built-in default allowlist")
		}
	}
	if configuration.FilterMode == "" {
		configuration.FilterMode = "blacklist"
	}

	// Validate the per-channel rules now, so a bad setting is reported once
	// at load time instead of on every upload. Uploads themselves parse
	// silently and fall back to the global rules (see channelRuleFor).
	if _, warnings := parseChannelRules(configuration.ChannelRules); len(warnings) > 0 && p.API != nil {
		for _, warning := range warnings {
			p.API.LogWarn(warning)
		}
	}

	p.setConfiguration(configuration)
	return nil
}

// parseChannelRules parses the ChannelRules JSON setting into per-channel
// rules. It is deliberately forgiving: a broken entry is skipped (with a
// warning) and that channel falls back to the global rules; a broken whole
// document is ignored the same way, so a bad setting can neither block
// every upload nor let a blocked file through. An empty extensions array
// is not broken: it is a valid rule read literally — a whitelist with no
// extensions blocks every file in that channel, a blacklist with no
// extensions blocks none. Only a missing extensions field is invalid.
// It returns the usable rules and the warning messages for the caller to
// log.
func parseChannelRules(raw string) (map[string]ChannelRule, []string) {
	rules := make(map[string]ChannelRule)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return rules, nil
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return rules, []string{"ChannelRules JSON is invalid, ignoring all channel rules"}
	}

	var warnings []string
	for channelID, entry := range doc {
		rule, ok, why := parseChannelRuleEntry(entry)
		if !ok {
			warnings = append(warnings, "Ignoring invalid channel rule for channel "+channelID+": "+why)
			continue
		}
		rules[channelID] = rule
	}
	return rules, warnings
}

// parseChannelRuleEntry parses one channel rule. An empty extensions array
// (or one that normalizes to nothing) is a valid rule with an empty set,
// read literally by the extension check; a missing extensions field is
// still invalid, as is a missing or unknown mode.
func parseChannelRuleEntry(entry json.RawMessage) (ChannelRule, bool, string) {
	var raw channelRuleJSON
	if err := json.Unmarshal(entry, &raw); err != nil {
		return ChannelRule{}, false, "rule must be an object with mode and extensions"
	}
	if raw.Mode == nil {
		return ChannelRule{}, false, "missing mode"
	}
	var mode filter.FilterMode
	switch {
	case strings.EqualFold(*raw.Mode, string(filter.ModeBlacklist)):
		mode = filter.ModeBlacklist
	case strings.EqualFold(*raw.Mode, string(filter.ModeWhitelist)):
		mode = filter.ModeWhitelist
	default:
		return ChannelRule{}, false, "mode must be blacklist or whitelist"
	}
	if raw.Extensions == nil {
		return ChannelRule{}, false, "missing extensions"
	}
	exts := make(map[string]struct{})
	for _, ext := range raw.Extensions {
		if clean := filter.NormalizeExtension(ext); clean != "" {
			exts[clean] = struct{}{}
		}
	}
	name := ""
	if raw.Name != nil {
		name = *raw.Name
	}
	return ChannelRule{Mode: mode, Extensions: exts, Name: name}, true, ""
}

// channelRuleFor returns the channel's own extension rule, if one is
// configured and valid. It parses the current ChannelRules setting on every
// call, so a change in the System Console applies to the next upload without
// a restart. An empty channel ID (bulk import) has no channel rule.
func (p *Plugin) channelRuleFor(channelID string) (ChannelRule, bool) {
	if channelID == "" {
		return ChannelRule{}, false
	}
	rules, _ := parseChannelRules(p.getConfiguration().ChannelRules)
	rule, ok := rules[channelID]
	return rule, ok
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
