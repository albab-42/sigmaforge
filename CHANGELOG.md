# Changelog

Each version below has a Git tag. Version 2 was never archived, so it has no tag.

## 4.0.0rc7 (2026-12-17)

Retested on the official Wazuh 5.0.0 release.

- **Custom rules need a detector.** Wazuh creates none for rules in the custom space, and without one they never alert. The
  report, the Migrate page and the documents now say so and where to create it.
- Follows the decoder changes in the 5.0.0 ruleset: OpenSSH 9.8 program names, where `su`, `sudo` and PAM keep the target
  user, and Debian package logs.
- Rules on `sca.check.previous_result` convert. Only Wazuh 5 agents send that field, so they get a `PARTIAL-FIELD` note.
- Rules that only the syslog header or plain JSON decoder reads no longer get a default integration. Wazuh removed the one
  they used.
- 1,294 of the 3,808 stock rules that can alert convert (34.0%), or 60.8% of those Wazuh 5.0.0 can express.

## 4.0.0rc6 (2026-12-15)

- **ATT&CK coverage**, a new page opened from Migrate and a command, `tools/coverage.py`. It shows which published ATT&CK
  analytics your converted rules can observe. What tags claim, what rule logic reads and what your telemetry holds stay three
  separate answers. Also writes ATT&CK Navigator layers and CSV.
- ATT&CK tables updated to version 20.1. Rules tagged Defense Evasion got a tactic that no longer exists; they now get Stealth
  or Defense Impairment from their own techniques, and a note when those do not decide it.
- Technique ids that ATT&CK has retired are replaced by their successors, with a note.

## 4.0.0rc5 (2026-12-15)

- Explore has zoom: buttons, Ctrl and the mouse wheel, or fit to the box. Drag to move around.
- **View rule tree** draws one rule by itself, with its parents on the left and its children on the right.
- A search that finds nothing in the chosen list offers to search all rules.

## 4.0.0rc4 (2026-12-15)

- Migrate shows your own rules and Wazuh's stock rules separately. With an alerts file it also counts how many of the
  rules that raised alerts carry over.
- Optional repair for Sysmon rules that test `rule.mitre.id`: they test the technique in Sysmon's RuleName instead. Off by
  default, and only useful if your Sysmon configuration writes `technique_id=...` there.
- 22 more stock rules and 4 more monitors, all for Cisco FTD. Their mapping was read from the Wazuh 5.0.0 decoder source
  and has not been replayed on a server yet.

## 4.0.0rc3 (2026-12-14)

- Rules that count events (`frequency` with `if_matched_sid` or `if_matched_group`) become alerting monitors for Wazuh 5.
- A folder is read with all its subfolders, also when it holds archives or backup files. One archive without rules no
  longer stops the load.
- Convert runs as soon as a rule is pasted. When no rule can be written, the result box says why.
- A rule with several parents and no condition of its own now converts.
- Large Sigma folders load about six times faster.

## 4.0.0rc2 (2026-12-14)

- The offline log test no longer names a winning rule. It lists rules whose pattern fits the line, best match first.
- Check recognises the 50 rules Wazuh ships with ids above 99999 and no longer counts them as yours.
- `lint`, `graph` and `logtest` exit with an error when a path does not exist. Before, a mistyped folder passed as clean.
- Sending a source to your own integration no longer switches off the checks on what its events contain.

## 4.0.0rc1 (2026-12-14)

- New target: the Sigma rules that Wazuh 5.0.0 loads. The beta5 format of version 3 remains readable as `wazuh5-yaml`.
- Migrate, for a whole ruleset at once, in the browser and on the command line.
- New interface with light and dark themes.
- Corrections to the XML reader, case sensitivity and the checker, listed in the [reference](docs/REFERENCE.md#what-version-4-changed).

## 3.0.0 (2026-09-17)

- Converted rules are anchored to the stock Wazuh rule that decodes their source.
- Alternatives that differ in one field's values are merged instead of written as separate rules.
- Wider field maps, support for Wazuh rule variables, and a bundled index of the stock rules.

## 1.1.0 (2026-09-09)

- First archived version: conversion between Wazuh 4, Sigma and ElastAlert2, the rule tree, the checker and the log test.
