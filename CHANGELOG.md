# Changelog

Each version below has a Git tag. Version 2 was never archived, so it has no tag.

## Unreleased

**SigmaForge manages rules now, not only converts them.** Add, edit, copy, disable, enable and delete Wazuh 4 rules, or
edit a whole rule file of any format, then save or download the changed files.

- Rules are changed from their details in Explore and on the new **Manage** page, which lists unsaved changes with the
  lines that change, disabled rules and every file.
- Every change is checked against the whole ruleset before it can be made, and refused when it would break something:
  a file that no longer reads, a duplicate id, a parent that is not loaded, removing a rule others depend on, or a new
  error from the checks. The request must come back with the file versions it was checked against and a confirmation,
  so a stale page or a double click changes nothing.
- Deleting needs the rule id typed, and a new rule cannot keep the template's placeholders. A disabled rule stays in its
  file as a comment. Wazuh's own files are read-only: **Change a copy** writes an `overwrite="yes"` copy instead.
- Changes stay in SigmaForge until saved, with Undo and Discard. Loading other rules over unsaved changes is refused, and
  the browser asks before the page is left. Saving backs up each file to `backups/`, keeps its line endings and encoding,
  writes atomically and refuses a file changed on disk since it was read.
- `sigmaforge serve` allows changes only when it serves this computer. `--allow-edits` allows them on a shared server,
  `--read-only` turns them off everywhere.

Found by running converted ElastAlert rules end to end on Wazuh 5.0.0: raw Windows EventXML through the engine's
decoders, then the converted rules through the detection engine.

- **Sysmon EventType tests now fire on Wazuh 5.** The 5.0.0 decoder copies EventType into `event.action` and then
  overwrites it: every event 13 becomes `registry-value-modified`, CreateKey and DeleteKey become `registry-key-created`
  and `registry-key-deleted`. A converted `EventType: SetValue` test matched nothing. Tests are now rewritten to the stored
  values for any operator (`EVENTTYPE-REWRITTEN`), pipe events go to `event.reason`, and a test no Sysmon value
  satisfies is refused (`VALUE-NOT-EMITTED`). Sigma and Wazuh 4 / ElastAlert sources both.
- **Quotes in Windows values now match on Wazuh 5.** Wazuh 4 stores a Windows value JSON-escaped, a quote as `\"`
  as Wazuh 4.x writes eventchannel data. Only the doubled backslashes were undone, so a converted test on
  `name=\"domain admins\"` asked Wazuh 5 for a backslash it never stores. The quote escape is now undone too.
- **Two tests on one field no longer lose one.** When a case-folded pattern and an exact value tested the same field in
  one selection, rewriting exact patterns as terms dropped one of the two, so the rule matched more than its source.
- **New note `WIN-BACKSLASH-LONE`.** A Windows value test with a single backslash between two characters (`C:\Program`)
  never matched on Wazuh 4, which stores two. The converted rule can match on Wazuh 5, so the change is now pointed out.
  It fires on 1 of 4,486 stock Wazuh 4 rules (92005).

## 4.0.0rc11 (2026-12-23)

The ATT&CK coverage gains a second measure of what rule logic catches, **Detected by rule logic, any events**, beside the
strict one, which is unchanged.

- The strict measure credits a rule only on the events ATT&CK's analytic names. Good rules often catch a technique through
  other events: process injection in a PowerShell script block, while the analytic asks for Sysmon. The new measure
  counts a technique when a rule claims it (or one of its sub-techniques) and tests a word ATT&CK uses for it, on any events.
  Every rule the strict measure credits counts here too. Its unit is the technique, and telemetry is not applied.
- It is looser, and says so: checked by hand, 28 of the 31 techniques only it credits on three rule sets were right, and on
  60 random pairs from Wazuh 5.0.0's own rules it credited 18 of 31 real detections and none of 13 wrong tags.
- On Wazuh 5.0.0's ruleset: 114 of 509 techniques detected, 23 of them only through other events; 91 meet an analytic.
- The page shows it as panel 2, marks such techniques with a dashed border in the matrix and lists their rules in the
  technique's details. tools/coverage.py prints it, adds a column to techniques.csv and writes a third Navigator layer,
  layer-detected.json.
- Tried and left out: technique patterns learned from SigmaHQ's tagged rules. Measured on held-out rules and the hand
  sample, they added no correct credit.

## 4.0.0rc10 (2026-12-23)

Wazuh 5 rules can be loaded as they are, such as the ruleset Wazuh 5.0.0 ships, to see their ATT&CK coverage.

- A file whose title sits under `metadata` is read as a Wazuh 5 rule. It gets the result **Already Wazuh 5**: shown as it is,
  passed through byte for byte, and counted in the ATT&CK coverage, but not in the share that converts. Before, it was read as
  Sigma and converted again, which lost its title and changed its conditions.
- Explore lists these rules by their Wazuh 5 id and shows each one as it is. Convert and the other export formats refuse
  them: SigmaForge converts into Wazuh 5, not out of it.

Fixed in the ATT&CK coverage:

- Rules whose product is a Windows channel integration, such as `windows-sysmon`, were never matched to a log source, so
  Wazuh 5.0.0's own Windows rules could not count. On its ruleset the analytics shown covered went from 38 to 99 of 831.
- A placeholder such as `{{check.mitre.technique.id}}` in Wazuh's SCA rules was read letter by letter as technique ids.
- Sysmon event 13 and Security event 4657 both record a registry value being set, and count as the same event.
- A rule claiming only a parent technique was judged on each sub-technique's full word list, so a certutil decoding rule
  tagged T1027 counted for HTML Smuggling and SVG Smuggling. It now needs the sub-technique's strong terms, like any rule.
  On a test set this removed 10 wrong credits of 40.
- A rule that does not claim a technique is credited for it only by a strong term it is built on, not one of a long list
  of alternatives: a web shell rule listing mshta among ten child programs no longer counts as detecting mshta.

## 4.0.0rc9 (2026-12-17)

ElastAlert2 rules convert properly. What Wazuh 4 and Sigma rules convert to has not changed.

New:

- The reader understands whole ElastAlert2 filters: OR, NOT, brackets, value groups, wildcards, regexes and ranges in Lucene
  queries, and the usual query filters around them. Before, it read plain AND queries and refused the rest. It was checked
  against a real indexer ([WAZUH5.md](WAZUH5.md)).
- `frequency` rules become an alerting monitor plus a rule for the single event it counts. One that counts the alerts of a
  Wazuh 4 rule counts the findings of its converted version.
- `blacklist` and `whitelist` rules with their values in the rule.
- The log source is taken from the fields, so Windows rules no longer fail for lack of one.
- Rules that cannot have worked are named as such, with the place in the query. Where the meaning is plain, such as `-query:`
  instead of `filter:`, they are converted as meant and marked for review.
- Wazuh 4 rules that count over all agents (`global_frequency`) become monitors too.

Fixed:

- Only the first query of an ElastAlert2 `filter:` list was read. The others were dropped without a word.
- ElastAlert2 rules converted to Wazuh 4 XML tested `data.win...`, where Wazuh 4 rules need `win...`, and never matched.
- A Lucene regex covers the whole value. It was read as a search inside the value.
- The severity of an ElastAlert2 rule ignored its `priority`.
- ElastAlert2 rules whose query was not understood were still written in the Sigma and Wazuh 4 formats, without the part that
  was missing. They are refused now.

## 4.0.0rc8 (2026-12-17)

A full test of the tool before review. What the stock rules convert to has not changed.

SigmaForge now has a licence: GNU General Public License, version 2.

New:

- **Look around with Wazuh's own rules**, on the start page, loads the stock rules that ship with SigmaForge.
- **Download only your own rules.** With both loaded this is now the choice you start with, since Wazuh 5 brings its own
  version of the stock rules. Stock rules that your monitors count are included. On the command line it is `--own-only`.
- ATT&CK coverage is in the menu. The rule panel has Previous, Next and **Edit in Convert**. `/` jumps to the search box.
- The rule list and the Check findings can be downloaded as CSV, and Check can be searched.
- `sigmaforge --version`, `python -m sigmaforge`, and `serve --open`. `--alerts` also reads `alerts.json.gz`.
- The report and the Migrate page name the limit of 200 rules in the draft space when a download exceeds it.

Fixed:

- A rule that counts a stock rule with a CDB list, such as 80780, was converted into a search for the list's file name. The
  stock index now holds each rule's own XML, so a parent means the same whether you loaded it or not.
- A `frequency` or `timeframe` that is not a number stopped the whole file.
- One malformed rule could stop a whole migration. It is now reported by itself (`INPUT-MALFORMED`).
- Small YAML files built to unfold into millions of values hung the server. So did a runaway pattern in the offline log test,
  which now stops after 10 seconds.
- The server refuses host names it does not know, which closes off web pages elsewhere. If you use a domain name, add it to
  `SIGMAFORGE_ALLOWED_HOSTS`.
- Files in UTF-16 or Windows-1252 are read, and output in any language can be redirected on Windows.
- `pip install .` left out the configuration. The offline installation in SETUP.md left out setuptools.
- `migrate -o` names rule files that an earlier run left in the folder.
- Mistakes on the command line, such as a folder given to `convert`, get one sentence instead of a traceback.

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
