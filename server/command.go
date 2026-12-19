package main

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/mattermost/mattermost-file-blocker-ng/server/filter"
	"github.com/mattermost/mattermost-file-blocker-ng/server/i18n"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
)

const commandTrigger = "fileblocker"

func getCommand() *model.Command {
	return &model.Command{
		Trigger:          commandTrigger,
		DisplayName:      "File Blocker NG",
		Description:      "Manage and test Mattermost File Blocker NG policies",
		AutoComplete:     true,
		AutoCompleteDesc: "Available commands: status, test <filename>, help",
		AutoCompleteHint: "[command]",
	}
}

// ExecuteCommand handles slash command executions for /fileblocker.
// Admin-only: status dumps the security policy and test is a bypass oracle,
// so neither is available to regular users. An unresolvable caller (no API,
// GetUser error) is denied, not treated as an admin.
func (p *Plugin) ExecuteCommand(c *plugin.Context, args *model.CommandArgs) (resp *model.CommandResponse, appErr *model.AppError) {
	// Same reasoning as the upload hook: a panic here must not kill the
	// plugin process and take the upload checks down with it.
	defer func() {
		if r := recover(); r != nil {
			if p.API != nil {
				p.API.LogError("File Blocker NG recovered from a panic while handling a command",
					"panic", fmt.Sprintf("%v", r),
					"stack", string(debug.Stack()),
				)
			}
			resp = &model.CommandResponse{
				ResponseType: model.CommandResponseTypeEphemeral,
				Text:         i18n.T("en", "cmd.error_internal"),
			}
			appErr = nil
		}
	}()
	return p.executeCommand(c, args)
}

func (p *Plugin) executeCommand(c *plugin.Context, args *model.CommandArgs) (*model.CommandResponse, *model.AppError) {
	if args == nil {
		return nil, nil
	}

	locale := "en"
	isAdmin := false
	if args.UserId != "" && p.API != nil {
		if user, err := p.API.GetUser(args.UserId); err == nil && user != nil {
			if user.Locale != "" {
				locale = user.Locale
			}
			isAdmin = user.IsInRole(model.SystemAdminRoleId)
		}
	}

	if !isAdmin {
		return &model.CommandResponse{
			ResponseType: model.CommandResponseTypeEphemeral,
			Text:         i18n.T(locale, "cmd.not_permitted"),
		}, nil
	}

	raw := strings.TrimSpace(args.Command)
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return &model.CommandResponse{
			ResponseType: model.CommandResponseTypeEphemeral,
			Text:         i18n.T(locale, "cmd.provide_param"),
		}, nil
	}

	subcommand := ""
	if len(fields) > 1 {
		subcommand = strings.ToLower(fields[1])
	}

	switch subcommand {
	case "status":
		return p.handleCommandStatus(args.ChannelId, locale), nil
	case "test":
		if len(fields) < 3 {
			return &model.CommandResponse{
				ResponseType: model.CommandResponseTypeEphemeral,
				Text:         i18n.T(locale, "cmd.missing_arg"),
			}, nil
		}
		filename := fields[2]
		return p.handleCommandTest(args.ChannelId, filename, locale), nil
	case "help":
		fallthrough
	default:
		return p.handleCommandHelp(locale), nil
	}
}

func (p *Plugin) handleCommandStatus(channelID, locale string) *model.CommandResponse {
	config := p.getConfiguration()
	cfg := p.BuildCheckConfig()

	status := i18n.T(locale, "cmd.status_enabled")
	if !config.EnableBlocker {
		status = i18n.T(locale, "cmd.status_disabled")
	}

	modeText := i18n.T(locale, "cmd.status_mode_blacklist")
	if cfg.Mode == filter.ModeWhitelist {
		modeText = i18n.T(locale, "cmd.status_mode_whitelist")
	}

	// Effective extension rule for this channel: a channel exemption wins
	// over a channel rule, which wins over the global rules.
	ruleSource := i18n.T(locale, "cmd.source_global", map[string]string{"mode": modeText})
	ruleName := ""
	if channelID != "" {
		if _, exempt := p.GetExemptChannelIDs()[channelID]; exempt {
			ruleSource = i18n.T(locale, "cmd.source_exempt")
		} else if rule, ok := p.channelRuleFor(channelID); ok {
			ruleModeText := i18n.T(locale, "cmd.status_mode_blacklist")
			if rule.Mode == filter.ModeWhitelist {
				ruleModeText = i18n.T(locale, "cmd.status_mode_whitelist")
			}
			ruleSource = i18n.T(locale, "cmd.source_channel", map[string]string{"mode": ruleModeText})
			ruleName = rule.Name
		}
	}

	deepText := i18n.T(locale, "cmd.status_deep_off")
	if config.EnableDeepInspection {
		deepText = i18n.T(locale, "cmd.status_deep_on")
	}

	zipText := i18n.T(locale, "cmd.status_zip_off")
	if config.InspectZipArchives {
		zipText = i18n.T(locale, "cmd.status_zip_on")
	}

	adminExempt := i18n.T(locale, "cmd.status_admin_no")
	if config.AllowSystemAdmins {
		adminExempt = i18n.T(locale, "cmd.status_admin_yes")
	}

	formatsText := i18n.T(locale, "cmd.status_deep_off")
	if config.EnableDeepInspection {
		var enabled []string
		if config.BlockExecutables {
			enabled = append(enabled, i18n.T(locale, "cmd.format_executable"))
		}
		if config.BlockScripts {
			enabled = append(enabled, i18n.T(locale, "cmd.format_script"))
		}
		if config.BlockOfficeMacros {
			enabled = append(enabled, i18n.T(locale, "cmd.format_macro"))
		}
		if config.BlockHTML {
			enabled = append(enabled, i18n.T(locale, "cmd.format_html"))
		}
		if config.BlockArchives {
			enabled = append(enabled, i18n.T(locale, "cmd.format_archive"))
		}
		if len(enabled) == 0 {
			formatsText = i18n.T(locale, "cmd.formats_none")
		} else {
			formatsText = strings.Join(enabled, ", ")
		}
	}

	title := i18n.T(locale, "cmd.status_title")

	lines := []string{
		title,
		i18n.T(locale, "cmd.label_status", map[string]string{"value": status}),
		i18n.T(locale, "cmd.label_mode", map[string]string{"value": modeText}),
		i18n.T(locale, "cmd.label_blocked", map[string]string{"value": config.BlockedExtensions}),
		i18n.T(locale, "cmd.label_allowed", map[string]string{"value": config.AllowedExtensions}),
		i18n.T(locale, "cmd.label_deep", map[string]string{"value": deepText}),
		i18n.T(locale, "cmd.label_formats", map[string]string{"value": formatsText}),
		i18n.T(locale, "cmd.label_zip", map[string]string{"value": zipText}),
		i18n.T(locale, "cmd.label_admin", map[string]string{"value": adminExempt}),
		i18n.T(locale, "cmd.label_channel_id", map[string]string{"value": channelID}),
	}
	// The channel name is the display-only label from the channel rule,
	// so an admin can tell channels apart without reading the bare ID.
	// It is shown only when the channel rule is the effective source.
	if ruleName != "" {
		lines = append(lines, i18n.T(locale, "cmd.label_channel_name", map[string]string{"value": ruleName}))
	}
	lines = append(lines, i18n.T(locale, "cmd.label_rule_source", map[string]string{"value": ruleSource}))
	lines = append(lines, statusWarnings(config, cfg, channelID, len(p.GetExemptChannelIDs()), locale)...)

	msg := strings.Join(lines, "\n") + "\n"

	return &model.CommandResponse{
		ResponseType: model.CommandResponseTypeEphemeral,
		Text:         msg,
	}
}

// renderTestResult renders one simulation (this channel or global) as the
// verdict line plus the reason lines, so the admin sees why a file fails.
func renderTestResult(heading, filename string, result filter.CheckResult, locale string) []string {
	lines := []string{heading}
	if result.Allowed {
		lines = append(lines,
			i18n.T(locale, "cmd.test_verdict_allowed"),
			i18n.T(locale, "cmd.test_allowed_desc", map[string]string{"filename": filename}),
		)
		return lines
	}
	reason := result.Reason
	if result.ReasonKey != "" {
		reason = i18n.T(locale, result.ReasonKey, result.ReasonArgs)
	}
	lines = append(lines,
		i18n.T(locale, "cmd.test_verdict_blocked"),
		i18n.T(locale, "cmd.label_filename", map[string]string{"value": filename}),
		i18n.T(locale, "cmd.label_violation", map[string]string{"value": result.Violation}),
		i18n.T(locale, "cmd.label_reason", map[string]string{"value": reason}),
	)
	return lines
}

func (p *Plugin) handleCommandTest(channelID, filename, locale string) *model.CommandResponse {
	// An exempt channel skips every check, so the rule verdicts do not
	// apply there: say so instead of simulating them.
	if channelID != "" {
		if _, exempt := p.GetExemptChannelIDs()[channelID]; exempt {
			return &model.CommandResponse{
				ResponseType: model.CommandResponseTypeEphemeral,
				Text: fmt.Sprintf("%s\n%s\n",
					i18n.T(locale, "cmd.test_title", map[string]string{"filename": filename}),
					i18n.T(locale, "cmd.test_exempt"),
				),
			}
		}
	}

	globalCfg := p.BuildCheckConfig()
	globalResult := filter.ValidateFile(filename, nil, globalCfg, nil)

	lines := []string{
		i18n.T(locale, "cmd.test_title", map[string]string{"filename": filename}),
	}

	// The invoking channel's own rule, if it has one: simulate the upload
	// under that rule too, so the admin sees why a file passes in one
	// place and fails in another. A channel without a rule follows the
	// global rules, so only the global result is shown.
	if rule, ok := p.channelRuleFor(channelID); ok {
		channelCfg := p.BuildCheckConfig()
		channelCfg.Mode = rule.Mode
		if rule.Mode == filter.ModeWhitelist {
			channelCfg.AllowedExtensions = rule.Extensions
		} else {
			channelCfg.BlockedExtensions = rule.Extensions
		}
		channelResult := filter.ValidateFile(filename, nil, channelCfg, nil)
		lines = append(lines, renderTestResult(
			i18n.T(locale, "cmd.test_channel_heading"),
			filename, channelResult, locale,
		)...)
	} else {
		lines = append(lines, i18n.T(locale, "cmd.test_no_channel_rule"))
	}
	lines = append(lines, renderTestResult(
		i18n.T(locale, "cmd.test_global_heading"),
		filename, globalResult, locale,
	)...)

	return &model.CommandResponse{
		ResponseType: model.CommandResponseTypeEphemeral,
		Text:         strings.Join(lines, "\n") + "\n",
	}
}

func (p *Plugin) handleCommandHelp(locale string) *model.CommandResponse {
	help := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n",
		i18n.T(locale, "cmd.help_title"),
		i18n.T(locale, "cmd.help_status"),
		i18n.T(locale, "cmd.help_test"),
		i18n.T(locale, "cmd.help_help"),
	)

	return &model.CommandResponse{
		ResponseType: model.CommandResponseTypeEphemeral,
		Text:         help,
	}
}

// statusWarnings lists configuration combinations under which blocking is
// weaker than the settings above suggest, in plain language. The status
// output is what a non-specialist admin actually reads; a warn line in the
// server log is not. The section is always shown, so "no warnings" is a
// visible green light rather than an absence to interpret.
func statusWarnings(config *Configuration, cfg filter.CheckConfig, channelID string, exemptChannels int, locale string) []string {
	var warnings []string
	if !config.EnableBlocker {
		warnings = append(warnings, i18n.T(locale, "cmd.warn_disabled"))
	}
	if cfg.Mode == filter.ModeWhitelist {
		if len(cfg.AllowedExtensions) == 0 {
			warnings = append(warnings, i18n.T(locale, "cmd.warn_empty_allowlist"))
		}
	} else if len(cfg.BlockedExtensions) == 0 {
		warnings = append(warnings, i18n.T(locale, "cmd.warn_empty_denylist"))
	}
	if config.EnableDeepInspection && !config.BlockExecutables && !config.BlockScripts &&
		!config.BlockOfficeMacros && !config.BlockHTML && !config.BlockArchives {
		warnings = append(warnings, i18n.T(locale, "cmd.warn_deep_no_formats"))
	}
	if config.AllowSystemAdmins {
		warnings = append(warnings, i18n.T(locale, "cmd.warn_admin_exempt"))
	}
	if exemptChannels > 0 {
		warnings = append(warnings, i18n.T(locale, "cmd.warn_exempt_channels",
			map[string]string{"count": strconv.Itoa(exemptChannels)}))
	}
	if channelID != "" {
		if _, exempt := parseRawSet(config.ExemptChannelIDs)[channelID]; exempt {
			warnings = append(warnings, i18n.T(locale, "cmd.warn_this_channel_exempt"))
		}
	}

	lines := []string{i18n.T(locale, "cmd.warn_title")}
	if len(warnings) == 0 {
		return append(lines, i18n.T(locale, "cmd.warn_none"))
	}
	return append(lines, warnings...)
}
