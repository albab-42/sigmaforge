# The Wazuh 5 target: what was verified, and where

SigmaForge 4 compiles one way: Wazuh 4 XML, ElastAlert and Sigma into Wazuh 5
rules. This page records what that target actually is. Every item was read out
of source at the commits current on 2026-09-22; documentation was used only
where source agreed with it. When a later Wazuh 5 release changes one of these,
this is the page to re-check.

## Wazuh 5 rules are Sigma rules

The Wazuh 5 engine (wazuh/wazuh, tag v5.0.0-beta5, src/engine) decodes and
normalises only. The word "rules" appears in it only in SCA tests. Detection
runs in the indexer: the Content Manager plugin stores Sigma rules and Wazuh's
fork of OpenSearch Security Analytics compiles each one to a `query_string`
and runs it through a percolator
(wazuh/wazuh-indexer-plugins docs/ref/modules/ruleset-management/rules.md;
wazuh/wazuh-indexer-security-analytics rules/backend/OSQueryBackend.java).

So yes: they are the same Sigma, with a `metadata` block holding the title,
required `status` and `level` from closed sets, optional `mitre` (parallel id
and name arrays) and `compliance` blocks, and one field whose meaning changes.

## Facts that decide acceptance

`logsource.product` is a routing key, not a platform. It must equal the owning
integration's `metadata.title` exactly, may not contain spaces or
`\ / : * ? " < > |`, and a mismatch stores the rule where no detector reads it.
Every rule is therefore flagged ROUTE-CONFIRM until config/w5_routing.yml has
been checked against a 5.x deployment.

Every detection field must exist in the Wazuh Common Schema or the rule is
rejected. WCS is ECS 9.1 plus Wazuh fields: 2,319 fields, shipped as
config/wcs_fields.json from wcs/stateless/events/main/docs/fields.csv. It has
no winlog.*, no powershell.*, no process.target.*, and no fields for logon
type, granted access, call trace or integrity level.

Titles must be unique within a space, and a draft space holds 200 rules by
default (`plugins.content_manager.max_rules`, read on 5.0.0).

## Facts that decide meaning

Matching is case-sensitive and whole-value. `rule_analyzer` is a keyword
tokenizer with no lowercase filter (resources/mappings/detector-settings.json).
Standard Sigma is case-insensitive.

`re|i` is documented but not implemented. SigmaModifierFacade registers exactly
fifteen modifiers: contains, startswith, endswith, base64, base64offset, wide,
windash, re, cidr, all, lt, lte, gt, gte, exists. A rule using `|i`, `|m`,
`|s`, `|cased`, `|utf16le`, `|expand` or `|fieldref` fails to parse. So case
insensitivity is encoded into the regex as `[aA]` classes.

A regex is Lucene RegExp inside `field: /.../`. The backend strips a leading
`^` and trailing `$` and pads unpinned ends with `.*`; an anchor on one branch
of a top-level alternation anchors the whole pattern. It escapes only `"` and
`\`, so a `/` inside a regex ends the term early and breaks the query.

`not X` is true when the field is absent. The backend's unit test
(testConvertNotWithParenthesis) suggests the opposite; the live detection
endpoint was measured with one and with two fields (F-022, batch 4571). Wazuh 4
is different: an absent field fails a test, negated or not, so a negated
`<field>` also gets `field|exists: true`.

`not (a and not b)` is accepted and never fires (F-076). The compiler emits
`(not a or b)`. `not (a and b)`, `not (a or b)` and `(p and not q) or (...)`
are evaluated correctly.

One regex may hold at most 1,000 characters; a longer one is refused with 400.
The server pads a pattern with `.*` after that check, and one that then passes
1,000 is accepted and never fires (batch 4560). The compiler keeps a margin.
Long alternations are split into a list of patterns, which is an OR.

A `/` cannot appear in a regex. It travels as `[^ !-.0-<U+10FFFD>]`, a class
that names every other printable character (batch 4572).

A plain keyword compiles to a phrase over every field, which under a keyword
tokenizer means "some field equals this exactly", not "the event contains this".

`windash` expands only `-` and `/`, not the en, em and bar dashes the
documentation lists.

## Wazuh 4 facts the compiler depends on

OS_Match and OS_Regex compare through a lower-casing `charmap`
(src/os_regex/os_match_execute.c, os_regex_execute.c at v4.10.4): `<match>`,
`<regex>` and `<field>` without type="pcre2" are case-insensitive. pcre2 is
case-sensitive unless the pattern starts with `(?i)`. In OS_Regex `\.` means
any character and a bare `.` is literal.

Earlier SigmaForge versions said Wazuh 4 matching was case-sensitive across the
board. That was wrong for OS_Match and OS_Regex, and the MATCH-CASE notes those
versions emitted for them should be disregarded.

## How the compiler keeps meaning

Strings with letters become case-folded regexes, anchored by the modifier.
A regex that is one whole literal (`^4732$`) is emitted as an exact value: the
percolator can pick candidate rules by an exact term and cannot by a regex.

`not X` gains `field|exists: false` alternatives for Sigma and ElastAlert
sources only when the target profile (config/w5_target_profile.yml, written by
tools/w5probe.py) does not say they are unnecessary.

Windows Sigma categories gain an explicit event.code (process_creation is
event 1), because a Wazuh 5 rule runs against every event of its integration.

Keywords become unbound case-folded substring regexes. Address prefixes on ip
fields become CIDR. Sysmon's Hashes string splits into per-algorithm fields.
Top-level regex alternations split into separate values. Lookarounds,
backreferences and word boundaries are blocked. Level-0 Wazuh 4 rules are
skipped; their conditions live on in the children they are folded into.
Correlation rules are blocked: emitting only the base match would alert on
every event instead of at the threshold.

## Measured on the corpora

Stock Wazuh 4.x ruleset, 3,808 rules that can alert: 1,294 convert (34.0 %),
or 60.8 % of those Wazuh 5.0.0 can express. `sigmaforge migrate` lists the rest by
cause. The SigmaHQ and ElastAlert figures of earlier
versions predate the current compiler and were removed; tools/w5baseline.py
measures them again.

## ElastAlert2 filters

The reader was compared with the OpenSearch server inside Wazuh 5.0.0: 587 filters from rules in use, each run against
3,857 documents made to match it or narrowly miss it. 584 returned exactly the same documents. The other three
test a `.keyword` or boolean field that the test index did not have. Filters on analysed text, on ranges, and filters read as
meant rather than as written are not part of that comparison. Of 123 filters called broken, the server refuses 93; it accepts
the other 30 but reads them as something else, for example a regex that starts at one unescaped `/` and ends at the next.

## Counting rules as alerting monitors

Tested on a 5.0.0 lab server with the alerting plugin it ships (`wazuh-indexer-alerting`):

- All 56 monitors generated from two rulesets were accepted (201). The server refuses more than 10 at a time:
  `plugins.alerting.monitor.max_monitors` is 10.
- On synthetic findings, 60 in the window fired and 59 did not. Findings outside the window or of another rule were not
  counted, and grouping by `source.ip` separated the addresses.
- One event that matches two counted rules has two findings with one `event.doc_id`. Monitors that count several rules
  count distinct events, and 12 findings of 6 events stayed below a threshold of 12.

- An ElastAlert2 `frequency` rule without `query_key` becomes a query-level monitor. On 12 live findings it fired with a
  threshold of 12 and not with 13.

## What still needs a Wazuh 5 manager

107 of the 135 integrations ship disabled (ruleset content 1702). A rule for a disabled integration is
accepted and never fires; the migration report names the ones to enable.

A detector you create holds at most 50 rules: 50 were accepted and 51 refused
(400). Wazuh's own detectors are exempt and hold up to 127 (F-034, F-090).

Rules in the custom space get no detector by themselves, and never alert until
you create one (F-038, F-090). With one, 45 converted Windows rules ran live on
real agent events. The API wants the content id returned when the rule was
posted; the `_id` in the rule search gives "No custom rules found for IDs".

New field mappings should be confirmed by replaying a raw event through the
engine and the result through the Content Manager's logtest
endpoint.
