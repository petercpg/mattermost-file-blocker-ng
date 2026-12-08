package main

import (
	"testing"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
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

func TestParseChannelRules(t *testing.T) {
	set := func(exts ...string) map[string]struct{} {
		m := make(map[string]struct{}, len(exts))
		for _, e := range exts {
			m[e] = struct{}{}
		}
		return m
	}

	tests := []struct {
		name      string
		raw       string
		want      map[string]ChannelRule
		wantWarns int
	}{
		{"empty string", "", map[string]ChannelRule{}, 0},
		{"whitespace only", "  \n ", map[string]ChannelRule{}, 0},
		{
			"whitelist with messy extensions is normalized",
			`{"chan1": {"mode": "whitelist", "extensions": [".PDF", " pdf ", "pdf", "docx"]}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeWhitelist, Extensions: set("pdf", "docx")}},
			0,
		},
		{
			"mode is case-insensitive",
			`{"chan1": {"mode": "Blacklist", "extensions": ["exe"]}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeBlacklist, Extensions: set("exe")}},
			0,
		},
		{
			"unknown fields are ignored",
			`{"chan1": {"mode": "whitelist", "extensions": ["pdf"], "note": "images only"}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeWhitelist, Extensions: set("pdf")}},
			0,
		},
		{
			"name is kept and does not affect validation",
			`{"chan1": {"name": "Legal", "mode": "whitelist", "extensions": ["pdf"]}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeWhitelist, Extensions: set("pdf"), Name: "Legal"}},
			0,
		},
		{
			"name on an invalid rule does not rescue it",
			`{"chan1": {"name": "Legal", "mode": "allow", "extensions": ["pdf"]}}`,
			map[string]ChannelRule{}, 1,
		},
		{
			"duplicate channel key keeps the last one",
			`{"chan1": {"mode": "blacklist", "extensions": ["exe"]}, "chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeWhitelist, Extensions: set("pdf")}},
			0,
		},
		{"broken whole document", `{"chan1": `, map[string]ChannelRule{}, 1},
		{"document is an array", `[]`, map[string]ChannelRule{}, 1},
		{
			"bad mode",
			`{"chan1": {"mode": "allow", "extensions": ["pdf"]}}`,
			map[string]ChannelRule{}, 1,
		},
		{
			"missing mode",
			`{"chan1": {"extensions": ["pdf"]}}`,
			map[string]ChannelRule{}, 1,
		},
		{
			"missing extensions",
			`{"chan1": {"mode": "blacklist"}}`,
			map[string]ChannelRule{}, 1,
		},
		{
			"extensions not an array",
			`{"chan1": {"mode": "blacklist", "extensions": "pdf"}}`,
			map[string]ChannelRule{}, 1,
		},
		{
			"empty extensions array is a valid empty rule",
			`{"chan1": {"mode": "blacklist", "extensions": []}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeBlacklist, Extensions: set()}},
			0,
		},
		{
			"empty whitelist array is a valid empty rule",
			`{"chan1": {"mode": "whitelist", "extensions": []}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeWhitelist, Extensions: set()}},
			0,
		},
		{
			"extensions that normalize to nothing is a valid empty rule",
			`{"chan1": {"mode": "blacklist", "extensions": [".", "  "]}}`,
			map[string]ChannelRule{"chan1": {Mode: filter.ModeBlacklist, Extensions: set()}},
			0,
		},
		{
			"value is not an object",
			`{"chan1": "whitelist"}`,
			map[string]ChannelRule{}, 1,
		},
		{
			"one bad entry does not poison the good one",
			`{"bad": {"mode": "nope", "extensions": ["pdf"]}, "good": {"mode": "whitelist", "extensions": ["pdf"]}}`,
			map[string]ChannelRule{"good": {Mode: filter.ModeWhitelist, Extensions: set("pdf")}},
			1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, warnings := parseChannelRules(tc.raw)
			assert.Equal(t, tc.want, got)
			assert.Len(t, warnings, tc.wantWarns)
		})
	}
}

func TestChannelRuleFor(t *testing.T) {
	p := &Plugin{}
	p.setConfiguration(&Configuration{
		ChannelRules: `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`,
	})

	rule, ok := p.channelRuleFor("chan1")
	assert.True(t, ok)
	assert.Equal(t, filter.ModeWhitelist, rule.Mode)
	_, hasPDF := rule.Extensions["pdf"]
	assert.True(t, hasPDF)

	_, ok = p.channelRuleFor("chan2")
	assert.False(t, ok, "a channel with no rule must fall back to the global rules")

	_, ok = p.channelRuleFor("")
	assert.False(t, ok, "an empty channel ID has no channel rule")
}

func TestChannelRuleFor_EmptyExtensions(t *testing.T) {
	// An empty extensions array is a valid rule that resolves: a
	// whitelist with no extensions blocks everything in the channel,
	// a blacklist with no extensions blocks nothing. If the channel
	// should follow the global rules, remove it from ChannelRules.
	p := &Plugin{}
	p.setConfiguration(&Configuration{
		ChannelRules: `{
			"chan-empty-allow": {"mode": "whitelist", "extensions": []},
			"chan-empty-deny": {"mode": "blacklist", "extensions": []}
		}`,
	})

	rule, ok := p.channelRuleFor("chan-empty-allow")
	assert.True(t, ok, "an empty whitelist rule must resolve")
	assert.Equal(t, filter.ModeWhitelist, rule.Mode)
	assert.Empty(t, rule.Extensions)

	rule, ok = p.channelRuleFor("chan-empty-deny")
	assert.True(t, ok, "an empty blacklist rule must resolve")
	assert.Equal(t, filter.ModeBlacklist, rule.Mode)
	assert.Empty(t, rule.Extensions)
}

func TestOnConfigurationChange_ChannelRulesWarnings(t *testing.T) {
	loadBadRules := func(api *plugintest.API) {
		api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
			cfg := args.Get(0).(*Configuration)
			*cfg = Configuration{
				EnableBlocker: true,
				ChannelRules:  `{"chan1": {"mode": "nope", "extensions": ["pdf"]}}`,
			}
		}).Return(nil)
	}

	// A bad entry is reported once at load time.
	api := &plugintest.API{}
	loadBadRules(api)
	api.On("LogWarn", mock.Anything).Return()
	p := &Plugin{}
	p.API = api
	require.NoError(t, p.OnConfigurationChange())
	api.AssertCalled(t, "LogWarn", mock.Anything)
	api.AssertExpectations(t)

	// A valid setting logs nothing.
	api = &plugintest.API{}
	api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		cfg := args.Get(0).(*Configuration)
		*cfg = Configuration{
			EnableBlocker:     true,
			FilterMode:        "blacklist",
			BlockedExtensions: "exe",
			AllowedExtensions: "pdf",
			ChannelRules:      `{"chan1": {"mode": "whitelist", "extensions": ["pdf"]}}`,
		}
	}).Return(nil)
	p = &Plugin{}
	p.API = api
	require.NoError(t, p.OnConfigurationChange())
	api.AssertNotCalled(t, "LogWarn", mock.Anything)
	api.AssertExpectations(t)
}

func TestOnConfigurationChange_EmptyExtensionListsStayEmpty(t *testing.T) {
	// An empty list stays empty: the recommended list is in the help
	// text for the admin to copy and paste, and an empty list is a
	// deliberate choice. The server never applies manifest defaults
	// for settings that live in sections, so an unset list arrives
	// as "". An empty denylist in blacklist mode blocks nothing by
	// name, so it is logged as a warning; an empty denylist in
	// whitelist mode is irrelevant and an empty allowlist is
	// fail-closed, so neither logs.
	api := &plugintest.API{}
	api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		cfg := args.Get(0).(*Configuration)
		*cfg = Configuration{
			EnableBlocker: true,
			FilterMode:    "",
		}
	}).Return(nil)
	api.On("LogWarn", mock.Anything).Return()
	p := &Plugin{}
	p.API = api
	require.NoError(t, p.OnConfigurationChange())
	cfg := p.getConfiguration()
	assert.Equal(t, "blacklist", cfg.FilterMode)
	assert.Empty(t, cfg.BlockedExtensions)
	assert.Empty(t, cfg.AllowedExtensions)
	assert.Empty(t, p.BuildCheckConfig().BlockedExtensions)
	api.AssertCalled(t, "LogWarn", mock.Anything)
	api.AssertExpectations(t)

	// A saved list is respected and logs nothing.
	api = &plugintest.API{}
	api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		cfg := args.Get(0).(*Configuration)
		*cfg = Configuration{
			EnableBlocker:     true,
			FilterMode:        "blacklist",
			BlockedExtensions: "exe",
			AllowedExtensions: "pdf",
		}
	}).Return(nil)
	p = &Plugin{}
	p.API = api
	require.NoError(t, p.OnConfigurationChange())
	cfg = p.getConfiguration()
	assert.Equal(t, "exe", cfg.BlockedExtensions)
	assert.Equal(t, "pdf", cfg.AllowedExtensions)
	api.AssertNotCalled(t, "LogWarn", mock.Anything)
	api.AssertExpectations(t)

	// Empty lists in whitelist mode stay empty and log nothing.
	api = &plugintest.API{}
	api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		cfg := args.Get(0).(*Configuration)
		*cfg = Configuration{
			EnableBlocker: true,
			FilterMode:    "whitelist",
		}
	}).Return(nil)
	p = &Plugin{}
	p.API = api
	require.NoError(t, p.OnConfigurationChange())
	cfg = p.getConfiguration()
	assert.Equal(t, "whitelist", cfg.FilterMode)
	assert.Empty(t, cfg.BlockedExtensions)
	assert.Empty(t, cfg.AllowedExtensions)
	api.AssertNotCalled(t, "LogWarn", mock.Anything)
	api.AssertExpectations(t)
}
