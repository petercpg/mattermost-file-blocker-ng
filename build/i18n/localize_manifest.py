#!/usr/bin/env python3
"""Generate a localized plugin.json from a translation overlay.

The Mattermost manifest has no locale support for settings_schema strings:
display_name, help_text, section titles and friends are single literals
rendered as-is in the System Console. Shipping one bilingual manifest makes
the settings page twice as long and harder to read, so releases instead
build one bundle per language from the same codebase:

  - plugin.json in the repo stays the canonical English manifest.
  - build/i18n/settings-<locale>.json overlays translated display strings,
    keyed by section key and setting key.
  - This script validates the overlay against the manifest and writes a
    localized copy for packaging. Keys, types, defaults and option values
    are never touched, so both bundles share one plugin id and version and
    an admin can switch language by installing the other bundle; saved
    settings carry over.

Validation fails (exit 1) when the manifest gains a display string the
overlay does not translate, or the overlay keeps a key the manifest no
longer has, so a release can never silently ship a mixed-language
settings page.

Usage:
  localize_manifest.py --check
  localize_manifest.py --output plugin.json   # rewrite in place for packaging
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "plugin.json"
DEFAULT_OVERLAY = ROOT / "build" / "i18n" / "settings-zh-TW.json"

# Placeholders that are language-neutral examples (extension lists, JSON,
# channel IDs) need no translation. Anything that reads as a sentence does.
NEUTRAL_PLACEHOLDER = re.compile(r'^[a-z0-9_, {}\[\]":.\-]+$')


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def validate(manifest, overlay):
    """Return a list of problems; empty means the overlay is complete."""
    problems = []
    schema = manifest.get("settings_schema", {})

    for field in ("header", "footer"):
        if schema.get(field) and not overlay.get(field):
            problems.append(f"missing translation: settings_schema.{field}")
    for field in overlay:
        if field not in ("header", "footer", "sections"):
            problems.append(f"stale overlay key: {field}")

    overlay_sections = overlay.get("sections", {})
    manifest_sections = {s["key"]: s for s in schema.get("sections", [])}
    for key in overlay_sections:
        if key not in manifest_sections:
            problems.append(f"stale overlay section: {key}")

    for key, section in manifest_sections.items():
        translated = overlay_sections.get(key)
        if translated is None:
            problems.append(f"missing translation: section {key}")
            continue
        for field in ("title", "subtitle"):
            if section.get(field) and not translated.get(field):
                problems.append(f"missing translation: section {key}.{field}")

        overlay_settings = translated.get("settings", {})
        manifest_settings = {s["key"]: s for s in section.get("settings", [])}
        for skey in overlay_settings:
            if skey not in manifest_settings:
                problems.append(f"stale overlay setting: {key}.{skey}")

        for skey, setting in manifest_settings.items():
            entry = overlay_settings.get(skey)
            if entry is None:
                problems.append(f"missing translation: setting {key}.{skey}")
                continue
            for field in ("display_name", "help_text"):
                if setting.get(field) and not entry.get(field):
                    problems.append(
                        f"missing translation: setting {key}.{skey}.{field}")
            placeholder = setting.get("placeholder", "")
            if placeholder and not NEUTRAL_PLACEHOLDER.match(placeholder) \
                    and not entry.get("placeholder"):
                problems.append(
                    f"missing translation: setting {key}.{skey}.placeholder")
            overlay_options = entry.get("options", {})
            for option in setting.get("options", []):
                if not overlay_options.get(option["value"]):
                    problems.append(
                        f"missing translation: setting {key}.{skey} "
                        f"option {option['value']}")
            for value in overlay_options:
                if value not in {o["value"] for o in setting.get("options", [])}:
                    problems.append(
                        f"stale overlay option: {key}.{skey} option {value}")

    return problems


def apply_overlay(manifest, overlay):
    """Return a copy of the manifest with display strings translated."""
    manifest = json.loads(json.dumps(manifest))
    schema = manifest["settings_schema"]
    for field in ("header", "footer"):
        if overlay.get(field):
            schema[field] = overlay[field]
    for section in schema.get("sections", []):
        translated = overlay["sections"][section["key"]]
        for field in ("title", "subtitle"):
            if translated.get(field):
                section[field] = translated[field]
        for setting in section.get("settings", []):
            entry = translated["settings"][setting["key"]]
            for field in ("display_name", "help_text", "placeholder"):
                if entry.get(field):
                    setting[field] = entry[field]
            for option in setting.get("options", []):
                option["display_name"] = entry["options"][option["value"]]
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--overlay", default=str(DEFAULT_OVERLAY))
    parser.add_argument("--check", action="store_true",
                        help="validate the overlay only, write nothing")
    parser.add_argument("--output",
                        help="write the localized manifest to this path")
    parser.add_argument("--platform",
                        help="keep only this platform's server executable "
                             "(e.g. linux-amd64) for a single-platform bundle")
    args = parser.parse_args(argv)

    manifest = load(args.manifest)
    if args.overlay == "none":
        overlay = None
        problems = []
    else:
        overlay = load(args.overlay)
        problems = validate(manifest, overlay)
    if problems:
        for problem in problems:
            print(f"localize_manifest: {problem}", file=sys.stderr)
        return 1
    if args.check:
        print("localize_manifest: overlay complete")
        return 0
    if not args.output:
        parser.error("either --check or --output is required")
    localized = apply_overlay(manifest, overlay) if overlay else manifest
    if args.platform:
        executables = localized.get("server", {}).get("executables", {})
        if args.platform not in executables:
            print(f"localize_manifest: unknown platform {args.platform}",
                  file=sys.stderr)
            return 1
        localized["server"]["executables"] = {
            args.platform: executables[args.platform]}
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(localized, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"localize_manifest: wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
