package main

import (
	"testing"

	"github.com/mattermost/mattermost-file-blocker-ng/server/i18n"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func adminPlugin(t *testing.T) *Plugin {
	t.Helper()
	admin := &model.User{Id: "admin1", Username: "admin", Locale: "en", Roles: "system_admin"}
	api := &plugintest.API{}
	api.On("GetUser", mock.Anything).Return(admin, nil)

	p := &Plugin{}
	p.API = api
	p.setConfiguration(&Configuration{
		EnableBlocker:     true,
		FilterMode:        "blacklist",
		BlockedExtensions: "exe, bat, sh",
	})
	return p
}

func TestExecuteCommand(t *testing.T) {
	p := adminPlugin(t)
	c := &plugin.Context{}

	// 1. Status command (default English)
	resp, appErr := p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "File Blocker NG Status")
	assert.Contains(t, resp.Text, "Enabled")
	// Smart detection is off in this config, so the formats line shows off.
	assert.Contains(t, resp.Text, "Format Checks")

	// 2. Test command - blocked file. No channel in the args, so there is
	// no channel rule: only the global result is shown, with the reason.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker test malware.bat"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "Upload Blocked")
	assert.Contains(t, resp.Text, ".bat")
	assert.Contains(t, resp.Text, "no own rule")
	assert.Contains(t, resp.Text, "is in the denylist")

	// 3. Test command - allowed file
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker test document.pdf"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "Upload Allowed")
	assert.Contains(t, resp.Text, "no own rule")

	// 4. Test command - missing argument
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker test"})
	assert.Nil(t, appErr)
	assert.Contains(t, resp.Text, "Specify a file name to test")

	// 5. Help command
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker help"})
	assert.Nil(t, appErr)
	assert.Contains(t, resp.Text, "File Blocker NG Command Help")

	// 6. Direct localized status test
	zhStatus := p.handleCommandStatus("chan1", "zh-TW")
	assert.Contains(t, zhStatus.Text, i18n.T("zh-TW", "cmd.status_title"))
	assert.Contains(t, zhStatus.Text, "啟用中")
	assert.Contains(t, zhStatus.Text, "chan1", "status shows the channel ID so the admin can copy it")
	assert.Contains(t, zhStatus.Text, "全站規則", "a channel with no rule shows the global rule as the effective source")
}

func TestExecuteCommand_NonAdminDenied(t *testing.T) {
	// F7: status dumps the policy and test is a bypass oracle, so regular
	// users get nothing.
	user := &model.User{Id: "user1", Username: "tester", Locale: "en", Roles: ""}
	api := &plugintest.API{}
	api.On("GetUser", mock.Anything).Return(user, nil)

	p := &Plugin{}
	p.API = api
	p.setConfiguration(&Configuration{
		EnableBlocker:     true,
		FilterMode:        "blacklist",
		BlockedExtensions: "exe, bat, sh",
	})

	for _, cmd := range []string{"/fileblocker status", "/fileblocker test malware.bat", "/fileblocker help"} {
		resp, appErr := p.ExecuteCommand(&plugin.Context{}, &model.CommandArgs{UserId: "user1", Command: cmd})
		assert.Nil(t, appErr)
		assert.NotNil(t, resp)
		assert.Contains(t, resp.Text, "only available to system administrators", "command: %s", cmd)
		assert.NotContains(t, resp.Text, "File Blocker NG Status")
	}
}

func TestExecuteCommand_UnknownCallerDenied(t *testing.T) {
	// F7: a caller that cannot be resolved (no API, no user) is denied.
	p := &Plugin{}
	p.setConfiguration(&Configuration{
		EnableBlocker:     true,
		FilterMode:        "blacklist",
		BlockedExtensions: "exe, bat, sh",
	})

	resp, appErr := p.ExecuteCommand(&plugin.Context{}, &model.CommandArgs{Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "only available to system administrators")
}

func TestExecuteCommand_StatusChannelRuleSource(t *testing.T) {
	// Spec cases 15-16: status shows the current channel ID and which rule
	// applies to it — a channel rule (with its mode), the global rule, or a
	// channel exemption.
	admin := &model.User{Id: "admin1", Username: "admin", Locale: "en", Roles: "system_admin"}
	api := &plugintest.API{}
	api.On("GetUser", mock.Anything).Return(admin, nil)

	p := &Plugin{}
	p.API = api
	p.setConfiguration(&Configuration{
		EnableBlocker:     true,
		FilterMode:        "blacklist",
		BlockedExtensions: "exe, bat, sh",
		ExemptChannelIDs:  "chan-exempt",
		ChannelRules: `{
			"chan-rule": {"mode": "whitelist", "extensions": ["pdf", "png"]},
			"chan-named": {"name": "Legal", "mode": "whitelist", "extensions": ["pdf"]}
		}`,
	})
	c := &plugin.Context{}

	// Case 15: a channel with its own rule.
	resp, appErr := p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-rule", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "chan-rule")
	assert.Contains(t, resp.Text, "Channel rule")
	assert.Contains(t, resp.Text, "Allowlist")
	assert.NotContains(t, resp.Text, "Channel name", "a rule without a name shows no name line")

	// A channel rule with a name shows the name next to the rule source.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-named", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "chan-named")
	assert.Contains(t, resp.Text, "Channel rule")
	assert.Contains(t, resp.Text, "Channel name")
	assert.Contains(t, resp.Text, "Legal")
	zhNamed := p.handleCommandStatus("chan-named", "zh-TW")
	assert.Contains(t, zhNamed.Text, "頻道名稱")
	assert.Contains(t, zhNamed.Text, "Legal")

	// Case 16: a channel with no rule shows the global rule.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-plain", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "chan-plain")
	assert.Contains(t, resp.Text, "Global rule")
	assert.Contains(t, resp.Text, "Denylist")

	// Case 16: a DM shows its channel ID and the global rule.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "dm-channel", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "dm-channel")
	assert.Contains(t, resp.Text, "Global rule")

	// An exempt channel shows the exemption as the effective source.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-exempt", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "chan-exempt")
	assert.Contains(t, resp.Text, "Channel exempt")
}

func TestExecuteCommand_TestChannelAndGlobal(t *testing.T) {
	// Spec §6: test simulates the upload under both the invoking
	// channel's rule and the global rules, with the reason when blocked.
	admin := &model.User{Id: "admin1", Username: "admin", Locale: "en", Roles: "system_admin"}
	api := &plugintest.API{}
	api.On("GetUser", mock.Anything).Return(admin, nil)

	p := &Plugin{}
	p.API = api
	p.setConfiguration(&Configuration{
		EnableBlocker:     true,
		FilterMode:        "blacklist",
		BlockedExtensions: "exe, bat, sh",
		ExemptChannelIDs:  "chan-exempt",
		ChannelRules: `{
			"chan-strict": {"mode": "whitelist", "extensions": ["pdf"]},
			"chan-loose": {"mode": "whitelist", "extensions": ["pdf", "exe"]}
		}`,
	})
	c := &plugin.Context{}

	// Channel blocks, global allows: notes.txt is not in the channel
	// allowlist, but nothing in the global denylist matches it.
	resp, appErr := p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-strict", Command: "/fileblocker test notes.txt"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "This channel")
	assert.Contains(t, resp.Text, "Upload Blocked")
	assert.Contains(t, resp.Text, "The extension .txt is not in the allowlist.")
	assert.Contains(t, resp.Text, "Global rules")
	assert.Contains(t, resp.Text, "Upload Allowed")

	// Channel allows, global blocks: exe is in the channel allowlist
	// but in the global denylist.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-loose", Command: "/fileblocker test tool.exe"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "This channel")
	assert.Contains(t, resp.Text, "Upload Allowed")
	assert.Contains(t, resp.Text, "Global rules")
	assert.Contains(t, resp.Text, "Upload Blocked")
	assert.Contains(t, resp.Text, "The extension .exe is in the denylist.")

	// A channel without its own rule shows only the global result.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-plain", Command: "/fileblocker test notes.txt"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "no own rule")
	assert.Contains(t, resp.Text, "Global rules")
	assert.Contains(t, resp.Text, "Upload Allowed")
	assert.NotContains(t, resp.Text, "This channel (channel rule):", "no channel section is printed when the channel has no rule")

	// An exempt channel reports the exemption, not the rule verdicts:
	// tool.exe is in the global denylist, but the upload would be allowed
	// here because the exemption skips every check.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", ChannelId: "chan-exempt", Command: "/fileblocker test tool.exe"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "exempt")
	assert.Contains(t, resp.Text, "would be allowed")
	assert.NotContains(t, resp.Text, "Global rules")
	assert.NotContains(t, resp.Text, "Upload Blocked")
	assert.NotContains(t, resp.Text, "This channel (channel rule):")

	// Same simulation in Traditional Chinese: both sections and the
	// localized reason are shown.
	zh := p.handleCommandTest("chan-strict", "notes.txt", "zh-TW")
	assert.Contains(t, zh.Text, "目前頻道")
	assert.Contains(t, zh.Text, "阻擋上傳")
	assert.Contains(t, zh.Text, "副檔名 .txt 不在允許清單中")
	assert.Contains(t, zh.Text, "全站規則")
	assert.Contains(t, zh.Text, "允許上傳")

	// Same exemption in Traditional Chinese: no rule sections, only the
	// exemption line.
	zhExempt := p.handleCommandTest("chan-exempt", "tool.exe", "zh-TW")
	assert.Contains(t, zhExempt.Text, "豁免")
	assert.Contains(t, zhExempt.Text, "可以上傳")
	assert.NotContains(t, zhExempt.Text, "全站規則")
	assert.NotContains(t, zhExempt.Text, "阻擋上傳")

	// The help text describes the dual simulation.
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker help"})
	assert.Nil(t, appErr)
	assert.Contains(t, resp.Text, "this channel's rule and the global rules")
	assert.NotContains(t, resp.Text, "only the global rules")
}

func TestExecuteCommand_StatusWarnings(t *testing.T) {
	p := adminPlugin(t)
	c := &plugin.Context{}

	// Healthy config: the warnings section is present and green.
	resp, appErr := p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker status"})
	assert.Nil(t, appErr)
	assert.Contains(t, resp.Text, "Warnings")
	assert.Contains(t, resp.Text, "None. Blocking is active")

	// Denylist mode with an empty list blocks nothing by name: red flag.
	p.setConfiguration(&Configuration{EnableBlocker: true, FilterMode: "blacklist"})
	resp, _ = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker status", ChannelId: "chan1"})
	assert.Contains(t, resp.Text, "blocked-extensions list is empty")

	// Disabled plus admin exemption plus an exempt channel: all three
	// flags show, including that this channel is the exempt one.
	p.setConfiguration(&Configuration{
		EnableBlocker: false, FilterMode: "blacklist", BlockedExtensions: "exe",
		AllowSystemAdmins: true, ExemptChannelIDs: "chan1, chan2",
	})
	resp, _ = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker status", ChannelId: "chan1"})
	assert.Contains(t, resp.Text, "Blocking is turned OFF")
	assert.Contains(t, resp.Text, "System administrators are exempt")
	assert.Contains(t, resp.Text, "2 channel(s) are exempt")
	assert.Contains(t, resp.Text, "This channel is exempt")

	// Deep inspection with every format check off inspects nothing.
	p.setConfiguration(&Configuration{
		EnableBlocker: true, FilterMode: "blacklist", BlockedExtensions: "exe",
		EnableDeepInspection: true,
	})
	resp, _ = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker status"})
	assert.Contains(t, resp.Text, "every format check is off")
}
