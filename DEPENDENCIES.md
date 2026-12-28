# Dependencies reference

Every conversion produces a Dependencies section: the things an analyst has
to know before the output goes anywhere. This file explains each code.

You get it three ways:

```bash
sigmaforge convert local_rules.xml -t sigma            # printed to stderr
sigmaforge convert local_rules.xml -t sigma --deps-out notes.md
sigmaforge deps local_rules.xml -t sigma --json        # for tooling
```

and underneath the result in the Convert view of the web interface.

## How to read a note

Each one carries a **code**, a **kind** and a **severity**.

| Kind | Meaning |
|---|---|
| `applied` | SigmaForge changed something. Know what it did. |
| `confirm` | Correct as far as the tool can tell. You verify it. |
| `manual` | Could not be converted. Someone has to write it. |

| Severity | Heading it appears under | Meaning |
|---|---|---|
| `blocker` | Must resolve | Deploying as-is means the rule is wrong or dead |
| `attention` | Confirm before deploy | Likely to bite |
| `info` | For your information | Context, no action |

`--fail-on-blocker` makes the command exit non-zero when any blocker is
present, which is what you want in a pipeline.

Codes are stable. Reference them in tickets and review comments.

---

## Logic and structure

**`LOGIC-OR`** — the Sigma condition contains an OR. Wazuh 4 AND-s everything
inside a rule and has no OR at all, so the condition is expanded to
disjunctive normal form and emitted as one rule per branch. *Deploy all of
them together.* Deleting one silently removes a detection path with no error
at load time. This is the single most important structural difference between
the two formats.

**`LOGIC-OR5`** — the same situation converting to Wazuh 5, where `check`
supports OR natively, so rules that Wazuh 4 needed several copies of collapse
back into one asset. This is the one place migration makes a ruleset smaller.
When you migrate, look for sibling rules in the 4.x ruleset that exist only
because of the OR limitation.

**`LOGIC-NOT`** — a negated condition. Every format disagrees about what
negation means when the field is *absent*: Wazuh's `negate="yes"` is false,
Sigma's `not` is true. Decide which you want and test with a log that lacks
the field.

**`LOGIC-EMPTY`** — a rule with no field conditions of its own. In Wazuh this
is normal (it inherited everything through `if_sid`); in a flat format it
means "match everything". Either fold the parent conditions in or drop the
rule.

**`LOGIC-1OF`** — quantifiers such as `1 of selection_*` or `all of them` were
expanded into explicit AND/OR. Read the result against the original once; a
wildcard that matched an unexpected selection name shows up here.

**`LOGIC-NEAR`** — Sigma's `| near` temporal correlation has no Wazuh
equivalent and was not converted. Rebuild it as two rules plus a third with
`if_matched_sid` and a timeframe, or drop the rule.

**`LOGIC-DNF-CAP`** — the condition expanded past the 64-alternative cap and
branches were dropped. Do not deploy the truncated output; split the source
rule instead.

## Rule inheritance

This family is the reason a naive Wazuh-to-Sigma conversion is wrong.

**`PARENT-FOLD`** — SigmaForge walked the `if_sid`/`if_group` chain and merged
the parents' conditions into the converted rule, because Sigma has no
inheritance. Compare the folded rule against the parent chain once before you
trust it.

**`PARENT-UNRESOLVED`** — a parent was not in the converted input, so its
conditions could not be folded in and **the converted rule is broader than the
original**. Almost always a stock Wazuh rule. Fix it by converting your local
rules with the stock ruleset loaded alongside them:

```bash
cat /var/ossec/ruleset/rules/*.xml /var/ossec/etc/rules/local_rules.xml > all.xml
sigmaforge convert all.xml -t sigma -o converted.yml
```

**`PARENT-CONTEXT`** — parents were resolved from the loaded ruleset rather
than from the converted input. This is the Explore view's index doing work for
the Convert view: load `/var/ossec/ruleset/rules` once, and `if_sid 5710`
resolves for every conversion after it, without pasting stock rules into the
input. The note names the parents used, because the conversion is only as
complete as what is loaded — a different scope gives a different result.

**`PARENT-AMBIGUOUS`** — a parent reference points at more than one rule, so
there is no single set of conditions to inherit. `if_sid 1002,1003` means the
child runs after *either*; `if_group syslog` may match dozens of loaded rules.
Nothing is folded in, and the tool deliberately does not pick one — a wrong
guess narrows the rule silently, which is worse than not guessing. Decide
which case you are converting and write that parent's conditions in by hand.

**`CHILD-DETECTIONS`** — a rule being converted has children in the loaded
ruleset, and the children are where the detections live. Converting a parent
alone gives you the base match, not the detection built on it; if the parent
is level 0 or `noalert` it never raised an alert in Wazuh either. Convert the
children instead and let folding pull the parent in.

**`ANCHOR-INFERRED`** — Sigma rules have no parent, so each converted rule was
anchored to the stock Wazuh rule that already decodes that log source, using
`config/logsources.yml`. A `category: process_creation` rule gets
`if_group sysmon_event1`; a `service: security` rule gets `if_sid 60001`.
The anchor decides which events the rule ever sees, so check it against your
own ruleset — particularly if you have overwritten or renamed stock groups.

**`PARENT-NONE`** — a rule generated for Wazuh has no `if_sid`, `if_group` or
`decoded_as`, so the manager evaluates it against every event from every
agent. Both a performance problem on a busy manager and a false-positive
source. Anchor it to the decoder or parent group for its log source.

**`PARENT-W5`** — `if_sid` has no equivalent in the Wazuh 5 engine, whose
`parents` list chains *decoders*, not rules. Rules that inherited their match
from a parent cannot be migrated automatically; the asset gets a
`~wazuh.rule.parent` marker instead of a check.

**`LOGSOURCE-GUESS`** — a converted Sigma rule has no `logsource`, so it
compiles to a backend query that searches everything. Wazuh anchors rules by
decoder and parent rule; Sigma anchors them by product/category/service, and
the anchor usually lives on a stock parent rather than on your local rule.
Same fix as `PARENT-UNRESOLVED`: convert with the stock ruleset loaded, so the
decoder can be inherited. Otherwise set `logsource` by hand.

## Correlation

**`CORR-FREQ`** — the rule uses frequency, `if_matched_sid` or `same_field`.
Correlation is the least portable thing in any rule format. **Confirm the
counted parent actually alerts on its own** — a frequency rule pointed at a
rule that never raises an alert stays silent forever and looks perfectly
healthy in the manager. Lint codes `CR005` and `CR006` test for this
specifically.

**`CORR-NOTIME`** — a frequency with no timeframe, which means the *source*
rule never correlated either. Fix the source before converting.

**`CORR-COUNTER-ONLY`** — the rule matches nothing itself; it exists only to
count how often another rule fired. The whole detection lives in the counted
parent plus the threshold, and the target format has no way to express that
relationship.

**`CORR-SIGMA`** — Wazuh correlation was written as a Sigma aggregation
(`count() by field`). Many Sigma backends do not support aggregations and drop
them silently, turning a threshold rule into a per-event rule. Check yours.

**`CORR-SIGMA2WZ`** — a Sigma aggregation became a Wazuh frequency rule, which
needs `if_matched_sid` or `if_matched_group` pointing at a rule that alerts,
plus a timeframe. Without a counted parent it never fires.

**`CORR-W5`** — frequency, timeframe, `same_field` and `if_matched_sid` are not
rule-level features in the Wazuh 5 engine. The values are preserved in the
asset's `metadata.documentation` so nothing is lost, but the asset will not
correlate on its own. Treat these as the hard part of the migration, not the
last part.

## Matching semantics

**`MATCH-CASE-SIGMA2WZ`** — Sigma matches case-insensitively by default and
Wazuh's pcre2 does not, so patterns are emitted with `(?i)`. Leaving it out is
a common reason a hand-translated rule reads correctly and never fires.

**`MATCH-CASE-WZ2SIGMA`** — the reverse. A pcre2 pattern without `(?i)` is
case-sensitive and Sigma is not, so the converted Sigma rule is *broader* than
that Wazuh rule. Usually fine; where casing was load-bearing, keep it exact with
`|re`. Wazuh's other two pattern types, OS_Match and OS_Regex, ignore case, so
rules using those are not affected.

**`MATCH-REGEX-OSREGEX`** — Wazuh `<regex>` and `<field>` use OS_Regex, which
is not PCRE. `+` and `*` apply only to the character classes `\w \d \s \p \W
\D \S`, and there are no groups or alternation. A pattern that relied on
OS_Regex behaviour does not mean the same thing after conversion.

**`MATCH-REGEX-RE2`** — Wazuh 5's `regex_match` helper uses RE2, which has no
backreferences and no lookaround. Any pattern with `(?=`, `(?!`, `(?<=` or
`\1` is rejected by the engine at load time. Rewrite before migrating rather
than discovering it during cutover.

**`MATCH-PCRE2`** — conditions are emitted as `type="pcre2"` rather than
`<match>` or `<regex>`, because those are OS_Match and OS_Regex and neither
behaves the way the source pattern expects. Needs a manager on 4.3 or later.

**`MATCH-SUBSTRING`** — Wazuh `<match>` is a substring test against the whole
log line, converted to `contains`. A whole-line contains is the most common
false-positive source in a converted ruleset; bind it to a field if you know
which one.

**`MATCH-ALTERNATION`** — an unescaped `|` inside `<match>` or `<regex>`
separates *alternative patterns* in OS_Match and OS_Regex; it is not a literal
pipe and not a grouped regex alternation. `<match>illegal user|invalid
user</match>` means either string, so it converts to two OR-ed values. If the
pipe was meant literally it should have been escaped in the source rule, and
the converted rule is now wrong.

**`MATCH-KEYWORD`** — a Sigma keyword search has no field to bind to, so it
became a whole-log-line match. Slower and looser than a field match.

**`MATCH-CIDR`** — CIDR expanded into a regex over the address text. A text
regex over an IP is not a subnet test. Check an address just inside and just
outside the range, and prefer Wazuh's native `<srcip>`/`<dstip>` where the
field allows it.

**`MATCH-NUMERIC`** — Wazuh rules compare strings, so `>` and `<` became text
patterns. Move the comparison into the decoder, or accept that the rule only
matches the exact values in the generated pattern.

**`MATCH-CDB`** — a `<list>` CDB lookup was converted as a placeholder. No
other format has CDB lists. Until you replace it, the rule does not test what
it used to.

**`MATCH-B64`** — base64 or utf16 value modifiers were **not** applied; the
plaintext value was emitted as-is. Encode it yourself or the rule never
matches the encoded field it was written for.

**`MATCH-MODIFIER`** — a Sigma modifier with no equivalent was ignored. Search
the warnings for `unsupported modifier`.

## Fields

**`FIELD-UNMAPPED`** — decoder field names with no entry in `config/fieldmaps/`
were carried through unchanged. A Wazuh decoder field name in a Sigma rule
only works on a Wazuh backend. Add the mapping and convert again if the rule
will be shared.

**`FIELD-W5-UNKNOWN`** — a target field is not in the Wazuh 5 field schema
(`config/wazuh5_fields.txt`, taken from the beta). Custom fields are allowed,
so the asset loads — but nothing populates a field the decoder does not
produce, and the rule never matches.

## Identity and metadata

**`ID-ALLOC`** — new rule ids were allocated from the configured local range.
The allocator only knows about the rules in this conversion, not what is
already deployed. Lint the target directory together with the new file before
loading it.

**`ID-SIGMA-UUID`** — Sigma requires a UUID, so each rule got a UUIDv5 derived
from its Wazuh rule id. Deterministic: re-converting produces the same UUID,
so a rule repository sees an update rather than a duplicate. Renumber the
Wazuh rule and the Sigma id changes with it.

**`ID-OVERWRITE`** — the source uses `overwrite="yes"` against a stock rule id.
The output represents your modified version only; say so in the description or
the next reader will not know.

**`LEVEL-MAP`** — Wazuh's 0–16 levels mapped onto Sigma's five severity bands.
Lossy, and does not round-trip to the same number.

**`META-LOST`** — Wazuh-only elements (`<options>`, `no_full_log`,
`alert_by_email`, `check_diff`) have no equivalent and were dropped. These
affect alerting, not matching, so the detection logic is intact.

## Wazuh 5 rules

These codes belong to the `wazuh5` target, the rules Wazuh 5.0.0 loads. A rule
that cannot be converted faithfully is not written, and the note names the
reason. The same reasons, counted over a whole ruleset, are the Migrate page and
`sigmaforge migrate`.

**`W5-BLOCKED`** — the rule was not written. The sentence says why, and starts
with one of the reasons in the first table below.

**`W5-SILENT`** — the rule never alerts in Wazuh 4 (level 0 or `noalert`), so it
is not written as a rule. Its conditions are carried into the rules under it.

**`W5-MONITOR`** — the rule counts events, so it was written as a monitor for
the alerting plugin instead of a rule. The notes `MONITOR-BASE`, `MONITOR-ACTION`,
`MONITOR-WINDOW`, `MONITOR-PARTIAL` and `MONITOR-CHILDREN` say what it counts,
where its alerts appear and how it differs from Wazuh 4.

**`ROUTE-CONFIRM`** — `logsource.product` was set to the integration that should
own the rule. It must equal the integration's title in your deployment exactly,
or the rule is stored where no detector reads it.

`config/w5_routing.yml` does not exist until you write it. It adds to the built-in
assignments, and the first key that matches a rule decides:

```yaml
routes:
  "decoder:my-app": "My application"     # or product:, category:, group:
no_integration: []                       # sources nothing in Wazuh 5 evaluates
```

### Why a rule is not written

| Code | Meaning |
|---|---|
| `ABSENCE-UNVERIFIED` | The decoder condition needs a "field must be absent" test that has not been seen working on 5.0.0. |
| `CASE-ALL-SLASH` | An `|all` list holds values with `/`, which cannot be made case-insensitive without turning AND into OR. |
| `CDB-LIST` | The rule looks up a CDB list. Wazuh 5 rules have no list lookup. |
| `CHANNEL-UNMAPPED` | The Windows channel it names has no confirmed counterpart in `event.dataset`. |
| `CONDITION-LIST` | A Sigma rule with several `condition` entries. Split it into one rule each. |
| `CONDITION-SYNTAX` | The Sigma `condition` could not be parsed. The note quotes the place. |
| `CORRELATION` | The rule counts events or follows a sequence (`frequency`, `if_matched_sid`). A Wazuh 5 rule sees one event at a time, and the note says why no alerting monitor could be written either. |
| `DUP-FIELD` | Two OR-lists on one field inside a list selection. Write them as two selections. |
| `EA-BROKEN` | The ElastAlert rule does not work as written: a bracket, quote or regex that does not close, a `/` that is not escaped, no filter. The note quotes the place. |
| `EA-QUERY-UNSUPPORTED` | The ElastAlert filter uses something Wazuh 5 rules lack, such as a fuzzy search or a word without a field. The note names it. |
| `EA-RULE-REFERENCE` | The ElastAlert rule looks for alerts by rule number or group. Convert the Wazuh 4 rule it names. One that only counts such alerts becomes a monitor. |
| `EXCEPTION-UNFOLDED` | A child rule takes events away from this one in Wazuh 4 and cannot be written as a filter. Without it the rule would alert too often. |
| `FIELD-BY-EVENT` | 5.0.0 writes the field to different places for different events, and the rule does not say which events it means. |
| `FIELD-NOT-EMITTED` | The 5.0.0 decoders drop this value, for example the Windows provider name. |
| `FIELD-NOT-INDEXED` | The field exists in the schema but is not indexed, so no rule can search it. |
| `FIELD-UNKNOWN` | No counterpart is known for the field. If you know it, add it to `config/w5_fieldmap.yml`. |
| `FIELD-UNSUPPORTED` | The field has no counterpart in the Wazuh Common Schema. The note gives the detail. |
| `FIELDLESS-RULE` | A condition names no field, which makes the whole detector slow. Only with `--unbound-match block`. |
| `FLAVOR-UNKNOWN` | It is not clear which of the two Wazuh 4 pattern languages is meant, and they read this one differently. |
| `HASH-AMBIGUOUS` | The algorithm of a hash value cannot be told from its length. |
| `INTEGRATION-AMBIGUOUS` | The rule tests the `integration` field several times or negated. |
| `IP-MIXED` | Exact addresses and prefixes are mixed in one list. Split them. |
| `LOCATION-ANCHORED` | The rule matches the `(agent) ip->` prefix of `location`, which 5.0.0 does not store. |
| `MESSAGE-HEADER-STRIPPED` | The rule matches a log header that 5.0.0 removes from `message`. |
| `MESSAGE-NOT-EMITTED` | The rule matches the log text, and 5.0.0 stores no text for these events. |
| `META-RULE-REFERENCE` | The rule tests another rule's details, such as `rule.mitre.id`. Wazuh never puts those in an event, so it does not fire in Wazuh 4 either. On Sysmon events the Migrate page or `--sysmon-tags` can repair it. |
| `MODIFIER-UNSUPPORTED` | Wazuh 5 does not know this Sigma modifier. |
| `NEGATED-RANGE` | A negated range of status codes. |
| `NEVER-TRUE` | The rule excludes every event its source writes. |
| `NO-CONDITIONS` | Nothing is left to match on. The rule would fire on every event. |
| `OSMATCH-MIXED-ANCHORS` | Alternatives with and without `^` or `$` are mixed on a field that cannot express it. |
| `INPUT-MALFORMED` | The rule holds a value of the wrong kind, such as a list where a text belongs. Only this rule is left out. |
| `OUTCOME-NOT-EMITTED` | The rule needs the audit result, which 5.0.0 does not record for this source. |
| `PARENT-MULTI-ROUTE` | Its parents' events belong to different integrations, and one Wazuh 5 rule runs in one. Split the rule. |
| `PARENT-NARROWS` | A parent limits the rule in a way Wazuh 5 cannot. Without it the rule would alert too often. |
| `PARENT-UNANCHORED` | A parent only means "every event of this decoder", and no 5.0.0 field tells those events apart. |
| `PARENT-UNRESOLVED` | The parent is not in the stock rules or in what you loaded. Load it as well. |
| `REGEX-INVALID` | The pattern could not be translated. It may be invalid in Wazuh 4 as well. |
| `REGEX-LENGTH` | One pattern is longer than the 1,000 characters Wazuh 5 allows and is not a list that could be split. |
| `REGEX-SLASH` | The pattern still holds a bare `/`, which Wazuh 5 cannot carry. |
| `REGEX-UNSUPPORTED` | The pattern uses something the Wazuh 5 pattern language lacks, such as a lookahead or a backreference. |
| `ROUTE-NO-INTEGRATION` | Wazuh 5.0.0 has no integration for this source, so nothing would evaluate the rule. |
| `ROUTE-UNRESOLVED` | The source is not assigned to an integration yet. Add it to `config/w5_routing.yml`. |
| `SELECTION-SHAPE` | A Sigma selection that is neither a map nor a list. |
| `SEVERITY-MIXED` | One test mixes audit results with log levels. |
| `SEVERITY-PATTERN` | A severity test that is not a plain word. |
| `TYPE-MISMATCH` | The test does not fit the type of the field, for example a text pattern on a number. |
| `VALUE-NOT-EMITTED` | 5.0.0 never writes any of the values the rule looks for. |
| `VALUE-TRANSLATION` | The decoder translates this value through a table, and the test cannot be carried through it. |
| `W4-TAG-UNSUPPORTED` | A Wazuh 4 element limits the rule, for example by time of day, and has no counterpart. |

### What was changed, or rests on an assumption

| Code | Meaning |
|---|---|
| `ATTACK-ID-RETIRED` | The rule names a technique ATT&CK has replaced. Its successor was written. |
| `ATTACK-TACTIC-SPLIT` | Defense Evasion no longer exists. The rule's own techniques decided between Stealth and Defense Impairment. |
| `ATTACK-TACTIC-UNRESOLVED` | Defense Evasion no longer exists and the rule's techniques do not say what replaces it. No tactic was written: choose one. |
| `CASE-ENUMERATED` | Every upper and lower case spelling is listed, because the value holds a `/`. Exact. |
| `CASE-LITERAL` | Matching is case-sensitive because you chose `--case literal`. |
| `CASE-VARIANTS` | A long value with a `/`: only the original, lower and upper case spellings match. Confirm that is enough. |
| `CATEGORY-IMPLIED` | The Sigma category was written out as event codes. Confirm they are the ones you collect. |
| `CHANNEL-TO-DATASET` | A Windows channel test became `event.dataset`. |
| `DECODER-ANCHOR` | `decoded_as` became a test on a field only that decoder writes. |
| `DECODER-UNANCHORED` | `decoded_as` has no counterpart here. Other sources in the same integration may match too. |
| `DUP-FIELD-MERGED` | Two conditions on one field were joined with `|all`. |
| `DUP-FIELD-SPLIT` | Two OR-lists on one field were split into two selections. |
| `EVENTTYPE-REWRITTEN` | A test on Sysmon's EventType now tests what 5.0.0 stores instead: `event.action` `registry-value-modified` for every event 13, `registry-key-created` or `registry-key-deleted` for CreateKey and DeleteKey, and `event.reason` for pipe events. Read from the 5.0.0 decoder and checked by replay. |
| `EXCEPTION-FOLDED` | A child rule that silences this one in Wazuh 4 became a `not` filter. |
| `FIELD-CASE` | The field name was found by ignoring upper and lower case. |
| `FIELD-DERIVED` | The field was read from the 5.0.0 decoder source and not yet seen on a real event. Confirm with one. |
| `FIELD-INFERRED` | The field was mapped by reasoning, which the note gives. Confirm with one event. |
| `HAND-BOUND` | A decision from `config/w5_rule_overrides.yml` was applied. |
| `HASHES-SPLIT` | The Sysmon `Hashes` text became one field per algorithm. |
| `INTEGRATION-ANCHOR` | A test on `integration` chose where the rule goes. |
| `INTEGRATION-BY-FIELDS` | The fields it uses exist in one integration only, so it goes there. |
| `INTEGRATION-DISABLED` | The integration ships switched off. Until you enable it the rule loads and never fires. |
| `IP-PREFIX-CIDR` | Address prefixes became CIDR ranges. |
| `KEYWORD-ALL-FIELDS` | A text test on a Windows event searches any field, as Wazuh 4 searched the whole record. |
| `KEYWORD-SUBSTRING` | Sigma keywords match inside a value. A plain Wazuh 5 keyword must equal the whole value. |
| `KEYWORD-TO-MESSAGE` | `<match>` and `<regex>` became a test on `message`. |
| `MOD-UTF16LE` | `utf16le` became `wide`. |
| `NEGATION-ABSENT` | A `not` was extended so that events without the field still match, as in Sigma. |
| `NEGATION-GUARD` | The negated field must exist, as in Wazuh 4. |
| `NEGATION-NATIVE` | No extension was needed: the profiled version already treats a missing field as "not". |
| `NUMERIC-EXACT` | A pattern that meant one number became that number. |
| `PARENT-ALT-DROPPED` | One of several parents could not be resolved. Events that reach the rule only through it are missed. |
| `PARENT-ALTERNATIVES` | The rule has several parents, joined with OR. |
| `PARENT-ANY` | One parent has no test of its own, so the others add nothing. |
| `PROFILE-MISSING` | No target profile was found, so the slower and always correct form was used. Run `tools/w5probe.py`. |
| `PROVIDER-ANY` | A test for "any provider" was dropped. Every Windows event has one. |
| `PROVIDER-IMPLIED` | The provider test was dropped, because the channel and event id already imply it. |
| `REGEX-APPROX` | The pattern was approximated. The note says how; check it against a real value. |
| `REGEX-SPLIT` | A pattern over 1,000 characters was split into several. They mean the same together. |
| `ROUTE-FALLBACK` | The rule went to your fallback integration. |
| `SEVERITY-DIGIT` | A Cisco FTD severity pattern became exact numbers. Read from the decoder source, so try one event. |
| `SYSMON-TAG` | The rule, or one it runs under, was repaired to test the technique in Sysmon's RuleName. Check that your Sysmon configuration writes `technique_id=...` there. |
| `SEVERITY-REWRITE` | A severity test became `event.outcome` or `log.level`. |
| `SILENCER-DEAD` | A silencing child tests a field that never occurs, so it was left out. |
| `STATUS-PREFIX-RANGE` | A prefix of an HTTP status became a range. |
| `TITLE-DEDUPED` | The title was made unique. Wazuh 5 refuses duplicates. |
| `UNBOUND-BOUND-TO-MESSAGE` | A test without a field was tied to `message`. Events without text are not covered. |
| `UNBOUND-QUARANTINED` | A test without a field was kept and sent to a separate integration, because it is slow. |
| `VALUE-ANY` | A test that every event passes was dropped. |
| `VALUE-OUTSIDE-TABLE` | One of the values is never written by 5.0.0 and can never match. |
| `PARTIAL-FIELD` | Only some agents or decoders send this field, so the rule is silent for the others. The note says which. |
| `VALUE-TRANSLATED` | The value was replaced by the word 5.0.0 writes for it. |
| `W4-RATE-LIMIT` | Wazuh 4 limited how often the alert repeats. Wazuh 5 alerts every time. |
| `WINDASH` | A flag may start with `-`, `/`, or an en, em or bar dash, as Sigma defines `windash`. Wazuh 5's own modifier covers only the first two. |
| `WIN-BACKSLASH` | Doubled backslashes were halved. Wazuh 5 stores one where Wazuh 4 stores two. |
| `WIN-BACKSLASH-LONE` | The Wazuh 4 test asks for one backslash between two characters. Wazuh 4 stores every backslash of a Windows value twice, so the original never matched there. Wazuh 5 stores one, so the converted rule can match. Check that the value says what was meant. |

## Wazuh 5 beta assets (old format)

These codes belong to `wazuh5-yaml`, the engine asset published with 5.0.0-beta5.
Wazuh 5.0.0 does not load it. It is kept for reading old files.

**`SCHEMA-W5-BETA`** — the 5.x rule asset shape here is modelled on the
decoder asset contract published in `v5.0.0-beta5`. The engine ships JSON
schemas for decoders, filters and outputs but **not yet for rules**, so this
is an informed extrapolation. Export a shipped asset from the build you pin in
staging, diff it against the output, and adjust `config/wazuh5_schema.yml`.

**`W5-CHECK-INVALID`** — a condition contains a bracket or a comma, which the
engine's helper-call syntax cannot carry. The schema matches a helper call as
`name(...)` with no closing bracket inside the arguments, so a regex like
`C:\\(WINDOWS|Windows)\\(system32|System32)\\` cannot be written that way at
all. These assets are **rejected at load time**, not loaded imperfectly.
Rewrite the pattern without groups — a character class, or two separate
conditions — or hold those rules back and port them by hand. Common in tuned
rulesets, where exclusion patterns accumulate alternations over time.

**`W5-HELPERS`** — Wazuh 5 checks are helper calls and the semantics do not map
one-to-one onto Wazuh 4 elements. `string_equal` is byte-for-byte,
`contains`/`starts_with`/`ends_with` are literal substrings, `regex_match` is
RE2. Verify against the helper descriptions shipped with your engine build.

**`W5-EXPR-OPAQUE`** — the source asset used a check *expression string* rather
than a checklist, and expressions are read as one opaque condition. Rewrite as
a checklist before converting, or translate by hand.

**`DEPLOY-W5`** — assets load through the engine's catalog API, not by dropping
a file in a rules directory. Validate in staging and keep the 4.x rule alive in
parallel until the 5.x one has fired on the same event.

## ElastAlert2

**`EA-INDEX`** — the generated rules query the Wazuh **alerts** index, not raw
events. Every converted rule is therefore second-order: it only sees events
that already matched a Wazuh rule and passed the alert threshold. If the rule
was meant to detect something Wazuh does not already alert on, it will find
nothing no matter how correct the query is.

**`EA-SECOND-ORDER`** — the same fact in the other direction. A rule converted
*from* ElastAlert was only ever seeing alerts; moved into Wazuh it now runs
against every event, which changes both the volume and the available field
names.

**`EA-FIELDS`** — field names must match the alert document, not the decoder.
Wazuh writes decoder output under a `data.` prefix in the alerts index
(`data.srcip`, `data.win.eventdata.commandLine`). Check a real alert document.

**`EA-FREQ`** — correlation became an ElastAlert frequency rule. Set `realert`
deliberately or a noisy rule pages on every window it matches.

**`EA-SOURCE`** — the same, on a Wazuh 5 conversion: the rule now sees every
event and can fire more often.

**`EA-OR-SPLIT`** — the query has alternatives, and the target format only ANDs,
so each alternative became a rule. A Wazuh 5 rule holds them all in one.

**`EA-PRECEDENCE`** — AND and OR stand side by side without brackets. Lucene has
no precedence: `a AND b OR c` requires a and b, and c changes nothing. The rule
was converted the way ElastAlert runs it, which may not be what its author meant.

**`EA-OR-NOT`** — `a OR NOT b` means a and not b to Lucene. Converted that way.

**`EA-LOWERCASE`** — `and`, `or` and `not` in small letters are search words.

**`EA-ANY-VALUE`** — one alternative is `field:*`, so the rule can alert on
nearly everything. Usually a space in a value that was not escaped.

**`EA-QUOTED-WILDCARD`**, **`EA-REGEX-MEANT`**, **`EA-INDENT`**, **`EA-NO-FILTER`** — the rule cannot have worked in ElastAlert, but what it was meant to do is plain:
a `*` inside quotes, `^` or `$` in a Lucene regex, a missing indent, or the
query outside `filter:`. It was converted as meant. Expect alerts you never had.

**`EA-TEXT`** — `full_log` is indexed word by word, and the converted rule looks
for the same text anywhere in the line.

## Lint codes worth knowing

The linter has its own codes, reported by `sigmaforge lint` rather than in the
Dependencies section. One is worth naming here because it catches the failure
this whole tool was built around:

**`CR007`** — `if_matched_sid` points at a **stock** rule that never alerts on
its own (level 0, or a pure grouping rule). Correlation counts alerts, not
matches, so the chain stays silent no matter how many events arrive, and the
manager reports nothing wrong. The bundled stock index answers this without
you having to load `/var/ossec/ruleset/rules` first. `CR005` is the same
check against a rule in your own loaded set.

## Deployment

**`DEPLOY-XML`** — the output is a draft for review. Put it in
`/var/ossec/etc/rules/`, run `wazuh-logtest` against a real sample of the log
it targets, restart the manager, then confirm the rule id appears in the
alerts.

**`DEPLOY-SIGMA`** — the convention is one rule per file and this is a
multi-document stream. Split it before committing, and run `sigma check`
(sigma-cli) over the result.

---

## Suppressing a note

There is deliberately no suppression mechanism. If a note does not apply to
your ruleset, that is a judgement to record in the review, not a flag to set —
the next person converting the same rules needs to make that judgement again
with fresh eyes.

If a note is *wrong* rather than inapplicable, that is a bug in
`sigmaforge/dependencies.py`, and the detection logic for each code is a short
function you can read and fix.
