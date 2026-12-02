package main

import (
	"fmt"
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
func (p *Plugin) ExecuteCommand(c *plugin.Context, args *model.CommandArgs) (*model.CommandResponse, *model.AppError) {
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
		return p.handleCommandTest(filename, locale), nil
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
	if channelID != "" {
		if _, exempt := p.GetExemptChannelIDs()[channelID]; exempt {
			ruleSource = i18n.T(locale, "cmd.source_exempt")
		} else if rule, ok := p.channelRuleFor(channelID); ok {
			ruleModeText := i18n.T(locale, "cmd.status_mode_blacklist")
			if rule.Mode == filter.ModeWhitelist {
				ruleModeText = i18n.T(locale, "cmd.status_mode_whitelist")
			}
			ruleSource = i18n.T(locale, "cmd.source_channel", map[string]string{"mode": ruleModeText})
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

	msg := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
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
		i18n.T(locale, "cmd.label_rule_source", map[string]string{"value": ruleSource}),
	)

	return &model.CommandResponse{
		ResponseType: model.CommandResponseTypeEphemeral,
		Text:         msg,
	}
}

func (p *Plugin) handleCommandTest(filename, locale string) *model.CommandResponse {
	cfg := p.BuildCheckConfig()
	result := filter.ValidateFile(filename, nil, cfg, nil)

	var text string
	if result.Allowed {
		title := i18n.T(locale, "cmd.test_allowed_title")
		desc := i18n.T(locale, "cmd.test_allowed_desc", map[string]string{"filename": filename})
		text = fmt.Sprintf("%s\n%s\n%s", title, desc, i18n.T(locale, "cmd.test_global_only"))
	} else {
		title := i18n.T(locale, "cmd.test_blocked_title")
		reason := result.Reason
		if result.ReasonKey != "" {
			reason = i18n.T(locale, result.ReasonKey, result.ReasonArgs)
		}
		text = fmt.Sprintf(
			"%s\n%s\n%s\n%s\n%s\n",
			title,
			i18n.T(locale, "cmd.label_filename", map[string]string{"value": filename}),
			i18n.T(locale, "cmd.label_violation", map[string]string{"value": result.Violation}),
			i18n.T(locale, "cmd.label_reason", map[string]string{"value": reason}),
			i18n.T(locale, "cmd.test_global_only"),
		)
	}

	return &model.CommandResponse{
		ResponseType: model.CommandResponseTypeEphemeral,
		Text:         text,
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
