GO ?= $(shell command -v go 2> /dev/null)
NPM ?= $(shell command -v npm 2> /dev/null)
CURL ?= $(shell command -v curl 2> /dev/null)
MM_DEBUG ?=
GOPATH ?= $(shell go env GOPATH)
GO_TEST_FLAGS ?= -race
GO_BUILD_FLAGS ?=
MM_UTILITIES_DIR ?= ../mattermost-utilities
DLV_DEBUG_PORT := 2346
DEFAULT_GOOS := $(shell go env GOOS)
DEFAULT_GOARCH := $(shell go env GOARCH)

export GO111MODULE=on

# We need to export GOBIN to allow it to be set
# for processes spawned from the Makefile
export GOBIN ?= $(PWD)/bin

# You can include assets this directory into the bundle. This can be e.g. used to include profile pictures.
ASSETS_DIR ?= assets

## Define the default target (lists available commands)
.PHONY: default
default: help

# Verify environment, and define PLUGIN_ID, PLUGIN_VERSION, HAS_SERVER and HAS_WEBAPP as needed.
include build/setup.mk

# PLUGIN_VERSION comes from plugin.json, which permanently carries the
# 0.0.0-dev placeholder: release versions come from the git tag and are
# stamped into the bundle by the release workflow. Do not bump
# plugin.json for a release.
BUNDLE_NAME ?= $(PLUGIN_ID)-$(PLUGIN_VERSION).tar.gz

# Include custom makefile, if present
ifneq ($(wildcard build/custom.mk),)
	include build/custom.mk
endif

ifneq ($(MM_DEBUG),)
	GO_BUILD_GCFLAGS = -gcflags "all=-N -l"
else
	GO_BUILD_GCFLAGS =
endif


# ====================================================================================
# Used for semver bumping
PROTECTED_BRANCH := main
APP_NAME    := $(shell basename -s .git `git config --get remote.origin.url`)
CURRENT_VERSION := $(strip $(shell git describe --abbrev=0 --tags 2>/dev/null || echo "v0.1.0"))
LATEST_RELEASE_TAG_RAW := $(shell git tag -l "v*" --sort=-v:refname | grep -v '\-rc' | head -n 1 || true)
LATEST_RELEASE_TAG := $(strip $(LATEST_RELEASE_TAG_RAW))
ifeq ($(LATEST_RELEASE_TAG),)
LATEST_RELEASE_TAG := $(CURRENT_VERSION)
endif
VERSION_PARTS := $(subst ., ,$(subst v,,$(subst -rc, ,$(CURRENT_VERSION))))
MAJOR := $(word 1,$(VERSION_PARTS))
MINOR := $(word 2,$(VERSION_PARTS))
PATCH := $(word 3,$(VERSION_PARTS))
RC := $(shell echo $(CURRENT_VERSION) | grep -oE 'rc[0-9]+' | sed 's/rc//')
# Check if current branch is protected
define check_protected_branch
	@current_branch=$$(git rev-parse --abbrev-ref HEAD); \
	if ! echo "$(PROTECTED_BRANCH)" | grep -wq "$$current_branch" && ! echo "$$current_branch" | grep -q "^release"; then \
		echo "Error: Tagging is only allowed from $(PROTECTED_BRANCH) or release branches. You are on $$current_branch branch."; \
		exit 1; \
	fi
endef
# Check if there are pending pulls
define check_pending_pulls
	@git fetch; \
	current_branch=$$(git rev-parse --abbrev-ref HEAD); \
	if [ "$$(git rev-parse HEAD)" != "$$(git rev-parse origin/$$current_branch)" ]; then \
		echo "Error: Your branch is not up to date with upstream. Please pull the latest changes before performing a release"; \
		exit 1; \
	fi
endef
# Prompt for approval
define prompt_approval
	@read -p "About to bump $(APP_NAME) to version $(1), approve? (y/n) " userinput; \
	if [ "$$userinput" != "y" ]; then \
		echo "Bump aborted."; \
		exit 1; \
	fi
endef
# ====================================================================================

.PHONY: patch minor major patch-rc minor-rc major-rc

patch: ## to bump patch version (semver)
	$(call check_protected_branch)
	$(call check_pending_pulls)
	@$(eval BASE_VERSION := $(strip $(LATEST_RELEASE_TAG)))
	@$(eval BASE_VERSION_PARTS := $(subst ., ,$(subst v,,$(subst -rc, ,$(BASE_VERSION)))))
	@$(eval MAJOR := $(word 1,$(BASE_VERSION_PARTS)))
	@$(eval MINOR := $(word 2,$(BASE_VERSION_PARTS)))
	@$(eval PATCH := $(word 3,$(BASE_VERSION_PARTS)))
	@$(eval PATCH := $(shell echo $$(($(PATCH)+1))))
	$(call prompt_approval,$(MAJOR).$(MINOR).$(PATCH))
	@echo Bumping $(APP_NAME) to Patch version $(MAJOR).$(MINOR).$(PATCH)
	git tag -s -a v$(MAJOR).$(MINOR).$(PATCH) -m "Bumping $(APP_NAME) to Patch version $(MAJOR).$(MINOR).$(PATCH)"
	git push origin v$(MAJOR).$(MINOR).$(PATCH)
	@echo Bumped $(APP_NAME) to Patch version $(MAJOR).$(MINOR).$(PATCH)

minor: ## to bump minor version (semver)
	$(call check_protected_branch)
	$(call check_pending_pulls)
	@$(eval BASE_VERSION := $(strip $(LATEST_RELEASE_TAG)))
	@$(eval BASE_VERSION_PARTS := $(subst ., ,$(subst v,,$(subst -rc, ,$(BASE_VERSION)))))
	@$(eval MAJOR := $(word 1,$(BASE_VERSION_PARTS)))
	@$(eval MINOR := $(word 2,$(BASE_VERSION_PARTS)))
	@$(eval PATCH := $(word 3,$(BASE_VERSION_PARTS)))
	@$(eval MINOR := $(shell echo $$(($(MINOR)+1))))
	@$(eval PATCH := 0)
	$(call prompt_approval,$(MAJOR).$(MINOR).$(PATCH))
	@echo Bumping $(APP_NAME) to Minor version $(MAJOR).$(MINOR).$(PATCH)
	git tag -s -a v$(MAJOR).$(MINOR).$(PATCH) -m "Bumping $(APP_NAME) to Minor version $(MAJOR).$(MINOR).$(PATCH)"
	git push origin v$(MAJOR).$(MINOR).$(PATCH)
	@echo Bumped $(APP_NAME) to Minor version $(MAJOR).$(MINOR).$(PATCH)

major: ## to bump major version (semver)
	$(call check_protected_branch)
	$(call check_pending_pulls)
	@$(eval BASE_VERSION := $(strip $(LATEST_RELEASE_TAG)))
	@$(eval BASE_VERSION_PARTS := $(subst ., ,$(subst v,,$(subst -rc, ,$(BASE_VERSION)))))
	@$(eval MAJOR := $(word 1,$(BASE_VERSION_PARTS)))
	@$(eval MINOR := $(word 2,$(BASE_VERSION_PARTS)))
	@$(eval PATCH := $(word 3,$(BASE_VERSION_PARTS)))
	$(eval MAJOR := $(shell echo $$(($(MAJOR)+1))))
	$(eval MINOR := 0)
	$(eval PATCH := 0)
	$(call prompt_approval,$(MAJOR).$(MINOR).$(PATCH))
	@echo Bumping $(APP_NAME) to Major version $(MAJOR).$(MINOR).$(PATCH)
	git tag -s -a v$(MAJOR).$(MINOR).$(PATCH) -m "Bumping $(APP_NAME) to Major version $(MAJOR).$(MINOR).$(PATCH)"
	git push origin v$(MAJOR).$(MINOR).$(PATCH)
	@echo Bumped $(APP_NAME) to Major version $(MAJOR).$(MINOR).$(PATCH)

patch-rc: ## to bump patch release candidate version (semver)
	$(call check_protected_branch)
	$(call check_pending_pulls)
	@$(eval RC := $(shell echo $$(($(RC)+1))))
	$(call prompt_approval,$(MAJOR).$(MINOR).$(PATCH)-rc$(RC))
	@echo Bumping $(APP_NAME) to Patch RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)
	git tag -s -a v$(MAJOR).$(MINOR).$(PATCH)-rc$(RC) -m "Bumping $(APP_NAME) to Patch RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)"
	git push origin v$(MAJOR).$(MINOR).$(PATCH)-rc$(RC)
	@echo Bumped $(APP_NAME) to Patch RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)

minor-rc: ## to bump minor release candidate version (semver)
	$(call check_protected_branch)
	$(call check_pending_pulls)
	@$(eval MINOR := $(shell echo $$(($(MINOR)+1))))
	@$(eval PATCH := 0)
	@$(eval RC := 1)
	$(call prompt_approval,$(MAJOR).$(MINOR).$(PATCH)-rc$(RC))
	@echo Bumping $(APP_NAME) to Minor RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)
	git tag -s -a v$(MAJOR).$(MINOR).$(PATCH)-rc$(RC) -m "Bumping $(APP_NAME) to Minor RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)"
	git push origin v$(MAJOR).$(MINOR).$(PATCH)-rc$(RC)
	@echo Bumped $(APP_NAME) to Minor RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)

major-rc: ## to bump major release candidate version (semver)
	$(call check_protected_branch)
	$(call check_pending_pulls)
	@$(eval MAJOR := $(shell echo $$(($(MAJOR)+1))))
	@$(eval MINOR := 0)
	@$(eval PATCH := 0)
	@$(eval RC := 1)
	$(call prompt_approval,$(MAJOR).$(MINOR).$(PATCH)-rc$(RC))
	@echo Bumping $(APP_NAME) to Major RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)
	git tag -s -a v$(MAJOR).$(MINOR).$(PATCH)-rc$(RC) -m "Bumping $(APP_NAME) to Major RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)"
	git push origin v$(MAJOR).$(MINOR).$(PATCH)-rc$(RC)
	@echo Bumped $(APP_NAME) to Major RC version $(MAJOR).$(MINOR).$(PATCH)-rc$(RC)

## Checks the code style, tests, builds and bundles the plugin.
.PHONY: all
all: check-style test dist

## Ensures the plugin manifest is valid
.PHONY: manifest-check
manifest-check:
	./build/bin/manifest check

## Propagates plugin manifest information into the server/ and webapp/ folders.
.PHONY: apply
apply:
	./build/bin/manifest apply

## Install go tools
install-go-tools:
	@echo Installing go tools
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
	$(GO) install gotest.tools/gotestsum@v1.13.0

## Runs eslint and golangci-lint
.PHONY: check-style
check-style: manifest-check apply webapp/node_modules install-go-tools
	@echo Checking for style guide compliance

ifneq ($(HAS_WEBAPP),)
	cd webapp && npm run lint
	cd webapp && npm run check-types
endif

# It's highly recommended to run go-vet first
# to find potential compile errors that could introduce
# weird reports at golangci-lint step
ifneq ($(HAS_SERVER),)
	@echo Running golangci-lint
	$(GO) vet ./...
	$(GOBIN)/golangci-lint run ./...
endif

## Builds the server, if it exists, for all supported architectures, unless MM_SERVICESETTINGS_ENABLEDEVELOPER is set.
.PHONY: server
server:
ifneq ($(HAS_SERVER),)
ifneq ($(MM_DEBUG),)
	$(info DEBUG mode is on; to disable, unset MM_DEBUG)
endif
	rm -rf server/dist;
	mkdir -p server/dist;
ifneq ($(MM_SERVICESETTINGS_ENABLEDEVELOPER),)
	@echo Building plugin only for $(DEFAULT_GOOS)-$(DEFAULT_GOARCH) because MM_SERVICESETTINGS_ENABLEDEVELOPER is enabled
	cd server && env CGO_ENABLED=0 GOOS=$(DEFAULT_GOOS) GOARCH=$(DEFAULT_GOARCH) $(GO) build $(GO_BUILD_FLAGS) $(GO_BUILD_GCFLAGS) -trimpath -o dist/plugin-$(DEFAULT_GOOS)-$(DEFAULT_GOARCH);
else
	cd server && env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(GO_BUILD_FLAGS) $(GO_BUILD_GCFLAGS) -trimpath -o dist/plugin-linux-amd64;
	cd server && env CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(GO_BUILD_FLAGS) $(GO_BUILD_GCFLAGS) -trimpath -o dist/plugin-linux-arm64;
	cd server && env CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build $(GO_BUILD_FLAGS) $(GO_BUILD_GCFLAGS) -trimpath -o dist/plugin-darwin-amd64;
	cd server && env CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build $(GO_BUILD_FLAGS) $(GO_BUILD_GCFLAGS) -trimpath -o dist/plugin-darwin-arm64;
	cd server && env CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(GO_BUILD_FLAGS) $(GO_BUILD_GCFLAGS) -trimpath -o dist/plugin-windows-amd64.exe;
endif
endif

## Ensures NPM dependencies are installed without having to run this all the time.
webapp/node_modules: $(wildcard webapp/package.json)
ifneq ($(HAS_WEBAPP),)
	cd webapp && $(NPM) install
	touch $@
endif

## Builds the webapp, if it exists.
.PHONY: webapp
webapp: webapp/node_modules
ifneq ($(HAS_WEBAPP),)
ifeq ($(MM_DEBUG),)
	cd webapp && $(NPM) run build;
else
	cd webapp && $(NPM) run debug;
endif
endif

## Generates a tar bundle of the plugin for install.
.PHONY: bundle
bundle:
	rm -rf dist/
	mkdir -p dist/$(PLUGIN_ID)
	./build/bin/manifest dist
ifneq ($(wildcard $(ASSETS_DIR)/.),)
	cp -r $(ASSETS_DIR) dist/$(PLUGIN_ID)/
endif
ifneq ($(HAS_PUBLIC),)
	cp -r public dist/$(PLUGIN_ID)/
endif
ifneq ($(HAS_SERVER),)
	mkdir -p dist/$(PLUGIN_ID)/server
	cp -r server/dist dist/$(PLUGIN_ID)/server/
endif
ifneq ($(HAS_WEBAPP),)
	mkdir -p dist/$(PLUGIN_ID)/webapp
	cp -r webapp/dist dist/$(PLUGIN_ID)/webapp/
endif
ifeq ($(shell uname),Darwin)
	cd dist && tar --disable-copyfile -cvzf $(BUNDLE_NAME) $(PLUGIN_ID)
else
	cd dist && tar -cvzf $(BUNDLE_NAME) $(PLUGIN_ID)
endif

	@echo plugin built at: dist/$(BUNDLE_NAME)

## Builds and bundles the plugin.
.PHONY: dist
dist: apply server webapp bundle
ifeq ($(PLUGIN_ID),com.mattermost.plugin-starter-template)
	$(warning WARNING)
	$(warning You are building with the default plugin ID "com.mattermost.plugin-starter-template".)
	$(warning Consider editing plugin.json to configure your project with a unique plugin ID.)
endif

## Settings-page locales are discovered from build/i18n/settings-*.json
## overlays: dropping in a new overlay file is all it takes to ship
## another language bundle. English is the canonical manifest in the
## repo and needs no overlay.
SETTINGS_OVERLAYS := $(wildcard build/i18n/settings-*.json)

## Validates every settings translation overlay against plugin.json.
## Fails when a setting has no translation, so a release cannot silently
## ship a mixed-language settings page.
.PHONY: check-i18n
check-i18n:
	@for overlay in $(SETTINGS_OVERLAYS); do \
		echo "Checking $$overlay"; \
		python3 build/i18n/localize_manifest.py --overlay $$overlay --check || exit 1; \
	done

## Release bundles are split per platform: a universal bundle carries
## five server binaries and can exceed reverse-proxy upload limits
## (HTTP 413) in front of the Mattermost server. Each release bundle
## carries one platform's binary and a manifest listing only that
## platform. `make dist` still builds the universal bundle for local use.
PLATFORMS := linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64
OVERLAY_LOCALES := $(patsubst build/i18n/settings-%.json,%,$(SETTINGS_OVERLAYS))
DIST_LOCALES ?= en $(OVERLAY_LOCALES)

## Builds one bundle per settings-page language and platform: English
## plus every locale with an overlay in build/i18n/. The manifest has no
## locale support for settings strings, so each language is generated
## from the same codebase; plugin.json in the repo is never modified.
## All bundles share the plugin id and version; install the one matching
## your server platform and language, settings carry over if you switch.
.PHONY: dist-all
dist-all: check-i18n apply server webapp
	rm -rf dist dist-all-staging && mkdir -p dist dist-all-staging/$(PLUGIN_ID)
	@status=0; \
	for locale in $(DIST_LOCALES); do \
		if [ "$$locale" = "en" ]; then overlay=none; else overlay=build/i18n/settings-$$locale.json; fi; \
		for platform in $(PLATFORMS); do \
			name=$(PLUGIN_ID)-$(PLUGIN_VERSION)-$$locale-$$platform.tar.gz; \
			echo "Building $$name"; \
			rm -rf dist-all-staging/$(PLUGIN_ID) && mkdir -p dist-all-staging/$(PLUGIN_ID)/server/dist; \
			python3 build/i18n/localize_manifest.py --overlay $$overlay --platform $$platform --output dist-all-staging/$(PLUGIN_ID)/plugin.json || { status=1; break 2; }; \
			if [ -d $(ASSETS_DIR) ]; then cp -r $(ASSETS_DIR) dist-all-staging/$(PLUGIN_ID)/; fi; \
			if [ -d public ]; then cp -r public dist-all-staging/$(PLUGIN_ID)/; fi; \
			if [ -d webapp/dist ]; then mkdir -p dist-all-staging/$(PLUGIN_ID)/webapp && cp -r webapp/dist dist-all-staging/$(PLUGIN_ID)/webapp/; fi; \
			bin=server/dist/plugin-$$platform; \
			if [ "$$platform" = "windows-amd64" ]; then bin=$$bin.exe; fi; \
			cp $$bin dist-all-staging/$(PLUGIN_ID)/server/dist/ || { status=1; break 2; }; \
			(cd dist-all-staging && tar -czf ../dist/$$name $(PLUGIN_ID)) || { status=1; break 2; }; \
		done; \
	done; \
	rm -rf dist-all-staging; \
	if [ $$status -eq 0 ]; then ls -l dist/; fi; \
	exit $$status

## Builds only the Traditional Chinese bundles (all platforms).
.PHONY: dist-zh
dist-zh:
	$(MAKE) dist-all DIST_LOCALES=zh-TW

.PHONY: dist-zh
dist-zh: check-i18n
	cp plugin.json plugin.json.en.bak
	python3 build/i18n/localize_manifest.py --output plugin.json
	$(MAKE) dist BUNDLE_NAME=$(PLUGIN_ID)-$(PLUGIN_VERSION)-zh-TW.tar.gz; \
	status=$$?; \
	mv plugin.json.en.bak plugin.json; \
	./build/bin/manifest apply; \
	exit $$status

## Builds and installs the plugin to a server.
.PHONY: deploy
deploy: dist
	./build/bin/pluginctl deploy $(PLUGIN_ID) dist/$(BUNDLE_NAME)

## Builds and installs the plugin to a server, updating the webapp automatically when changed.
.PHONY: watch
watch: apply server bundle
ifeq ($(MM_DEBUG),)
	cd webapp && $(NPM) run build:watch
else
	cd webapp && $(NPM) run debug:watch
endif

## Installs a previous built plugin with updated webpack assets to a server.
.PHONY: deploy-from-watch
deploy-from-watch: bundle
	./build/bin/pluginctl deploy $(PLUGIN_ID) dist/$(BUNDLE_NAME)

## Setup dlv for attaching, identifying the plugin PID for other targets.
.PHONY: setup-attach
setup-attach:
	$(eval PLUGIN_PID := $(shell ps aux | grep "plugins/${PLUGIN_ID}" | grep -v "grep" | awk -F " " '{print $$2}'))
	$(eval NUM_PID := $(shell echo -n ${PLUGIN_PID} | wc -w))

	@if [ ${NUM_PID} -gt 2 ]; then \
		echo "** There is more than 1 plugin process running. Run 'make kill reset' to restart just one."; \
		exit 1; \
	fi

## Check if setup-attach succeeded.
.PHONY: check-attach
check-attach:
	@if [ -z ${PLUGIN_PID} ]; then \
		echo "Could not find plugin PID; the plugin is not running. Exiting."; \
		exit 1; \
	else \
		echo "Located Plugin running with PID: ${PLUGIN_PID}"; \
	fi

## Attach dlv to an existing plugin instance.
.PHONY: attach
attach: setup-attach check-attach
	dlv attach ${PLUGIN_PID}

## Attach dlv to an existing plugin instance, exposing a headless instance on $DLV_DEBUG_PORT.
.PHONY: attach-headless
attach-headless: setup-attach check-attach
	dlv attach ${PLUGIN_PID} --listen :$(DLV_DEBUG_PORT) --headless=true --api-version=2 --accept-multiclient

## Detach dlv from an existing plugin instance, if previously attached.
.PHONY: detach
detach: setup-attach
	@DELVE_PID=$(shell ps aux | grep "dlv attach ${PLUGIN_PID}" | grep -v "grep" | awk -F " " '{print $$2}') && \
	if [ "$$DELVE_PID" -gt 0 ] > /dev/null 2>&1 ; then \
		echo "Located existing delve process running with PID: $$DELVE_PID. Killing." ; \
		kill -9 $$DELVE_PID ; \
	fi

## Runs any lints and unit tests defined for the server and webapp, if they exist.
## The bundle is built first because integration tests deploy it to a Mattermost
## container. That image is published for linux/amd64 only — an arm64 host runs it
## emulated — so that is the single binary the server will ever look for.
.PHONY: test
test: install-go-tools
	$(MAKE) dist MM_SERVICESETTINGS_ENABLEDEVELOPER=true DEFAULT_GOOS=linux DEFAULT_GOARCH=amd64
ifneq ($(HAS_SERVER),)
	$(GOBIN)/gotestsum -- -v ./...
endif
ifneq ($(HAS_WEBAPP),)
	cd webapp && $(NPM) run test;
endif

## Runs any lints and unit tests defined for the server and webapp, if they exist, optimized
## for a CI environment.
.PHONY: test-ci
test-ci: install-go-tools
	$(MAKE) dist MM_SERVICESETTINGS_ENABLEDEVELOPER=true DEFAULT_GOOS=linux DEFAULT_GOARCH=amd64
ifneq ($(HAS_SERVER),)
	$(GOBIN)/gotestsum --format standard-verbose --junitfile report.xml -- ./...
endif
ifneq ($(HAS_WEBAPP),)
	cd webapp && $(NPM) run test;
endif

## Creates a coverage report for the server code.
.PHONY: coverage
coverage: apply webapp/node_modules
ifneq ($(HAS_SERVER),)
	$(GO) test $(GO_TEST_FLAGS) -coverprofile=server/coverage.txt ./server/...
	$(GO) tool cover -html=server/coverage.txt
endif

## Extract strings for translation from the source code.
.PHONY: i18n-extract
i18n-extract:
ifneq ($(HAS_WEBAPP),)
ifeq ($(HAS_MM_UTILITIES),)
	@echo "You must clone github.com/mattermost/mattermost-utilities repo in .. to use this command"
else
	cd $(MM_UTILITIES_DIR) && npm install && npm run babel && node mmjstool/build/index.js i18n extract-webapp --webapp-dir $(PWD)/webapp
endif
endif

## Disable the plugin.
.PHONY: disable
disable: detach
	./build/bin/pluginctl disable $(PLUGIN_ID)

## Enable the plugin.
.PHONY: enable
enable:
	./build/bin/pluginctl enable $(PLUGIN_ID)

## Reset the plugin, effectively disabling and re-enabling it on the server.
.PHONY: reset
reset: detach
	./build/bin/pluginctl reset $(PLUGIN_ID)

## Kill all instances of the plugin, detaching any existing dlv instance.
.PHONY: kill
kill: detach
	$(eval PLUGIN_PID := $(shell ps aux | grep "plugins/${PLUGIN_ID}" | grep -v "grep" | awk -F " " '{print $$2}'))

	@for PID in ${PLUGIN_PID}; do \
		echo "Killing plugin pid $$PID"; \
		kill -9 $$PID; \
	done; \

## Clean removes all build artifacts.
.PHONY: clean
clean:
	rm -fr dist/
ifneq ($(HAS_SERVER),)
	rm -fr server/coverage.txt
	rm -fr server/dist
endif
ifneq ($(HAS_WEBAPP),)
	rm -fr webapp/junit.xml
	rm -fr webapp/dist
	rm -fr webapp/node_modules
endif
	rm -fr build/bin/

.PHONY: logs
logs:
	./build/bin/pluginctl logs $(PLUGIN_ID)

.PHONY: logs-watch
logs-watch:
	./build/bin/pluginctl logs-watch $(PLUGIN_ID)

## Display this help screen with all available commands
.PHONY: help
help:
	@printf "Mattermost File Blocker NG - Build & Management Tool\n\n"
	@printf "Usage: make [target]\n\n"
	@printf "Core Targets:\n"
	@printf "  \033[36m%-20s\033[0m %s\n" "dist" "Generates the release tar bundle (.tar.gz) in dist/"
	@printf "  \033[36m%-20s\033[0m %s\n" "server" "Builds server plugin binaries for all supported platforms"
	@printf "  \033[36m%-20s\033[0m %s\n" "test" "Runs linter and unit tests"
	@printf "  \033[36m%-20s\033[0m %s\n" "test-server" "Runs server unit tests with race detection"
	@printf "  \033[36m%-20s\033[0m %s\n" "check-style" "Runs golangci-lint on the codebase"
	@printf "  \033[36m%-20s\033[0m %s\n" "apply" "Synchronizes plugin.json manifest into server/manifest.go"
	@printf "  \033[36m%-20s\033[0m %s\n" "clean" "Removes build artifacts, binaries, and dist folder"
	@printf "  \033[36m%-20s\033[0m %s\n" "all" "Executes check-style, test, and dist"
	@printf "\nServer Deployment & Management (Requires MM_SERVICESETTINGS_SITEURL & MM_ADMIN_TOKEN):\n"
	@printf "  \033[36m%-20s\033[0m %s\n" "deploy" "Builds and uploads plugin to target Mattermost server"
	@printf "  \033[36m%-20s\033[0m %s\n" "enable" "Enables the plugin on the Mattermost server"
	@printf "  \033[36m%-20s\033[0m %s\n" "disable" "Disables the plugin on the Mattermost server"
	@printf "  \033[36m%-20s\033[0m %s\n" "reset" "Restarts the plugin (disables and re-enables it)"
	@printf "  \033[36m%-20s\033[0m %s\n" "logs" "Fetches recent plugin logs from the server"
	@printf "  \033[36m%-20s\033[0m %s\n" "logs-watch" "Streams live plugin logs from the server"
	@printf "\nVersion Bumping (SemVer):\n"
	@printf "  \033[36m%-20s\033[0m %s\n" "patch" "Bumps patch version (e.g. 0.1.0 -> 0.1.1)"
	@printf "  \033[36m%-20s\033[0m %s\n" "minor" "Bumps minor version (e.g. 0.1.0 -> 0.2.0)"
	@printf "  \033[36m%-20s\033[0m %s\n" "major" "Bumps major version (e.g. 0.1.0 -> 1.0.0)"
	@printf "\n"

mock:
ifneq ($(HAS_SERVER),)
	go install go.uber.org/mock/mockgen@v0.6.0
	$(GOBIN)/mockgen -destination=server/command/mocks/mock_commands.go -package=mocks github.com/mattermost/mattermost-plugin-starter-template/server/command Command
	$(GOBIN)/mockgen -destination=server/store/kvstore/mocks/mock_kvstore.go -package=mocks github.com/mattermost/mattermost-plugin-starter-template/server/store/kvstore KVStore
endif
