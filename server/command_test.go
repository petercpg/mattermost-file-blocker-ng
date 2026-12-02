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

	// 2. Test command - blocked file
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker test malware.bat"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "Test Result: Upload Blocked")
	assert.Contains(t, resp.Text, ".bat")

	// 3. Test command - allowed file
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker test document.pdf"})
	assert.Nil(t, appErr)
	assert.NotNil(t, resp)
	assert.Contains(t, resp.Text, "Test Result: Upload Allowed")

	// 4. Test command - missing argument
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker test"})
	assert.Nil(t, appErr)
	assert.Contains(t, resp.Text, "Specify a file name to test")

	// 5. Help command
	resp, appErr = p.ExecuteCommand(c, &model.CommandArgs{UserId: "admin1", Command: "/fileblocker help"})
	assert.Nil(t, appErr)
	assert.Contains(t, resp.Text, "File Blocker NG Command Help")

	// 6. Direct localized status test
	zhStatus := p.handleCommandStatus("zh-TW")
	assert.Contains(t, zhStatus.Text, i18n.T("zh-TW", "cmd.status_title"))
	assert.Contains(t, zhStatus.Text, "啟用中")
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
