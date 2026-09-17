# Dependencies reference

Every conversion produces a Dependencies section: the things an analyst has
to know before the output goes anywhere. This file explains each code.

You get it three ways:

```bash
sigmaforge convert local_rules.xml -t sigma            # printed to stderr
sigmaforge convert local_rules.xml -t sigma --deps-out notes.md
sigmaforge deps local_rules.xml -t sigma --json        # for tooling
```

and underneath the output in the Convert view of the web interface.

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
Wazuh does not, so patterns are emitted with `(?i)`. This is the most common
reason a hand-translated rule reads correctly and never fires.

**`MATCH-CASE-WZ2SIGMA`** — the reverse. Wazuh is case-sensitive and Sigma is
not, so the converted Sigma rule is *broader* than the Wazuh rule. Usually
fine; where casing was load-bearing, keep it exact with `|re`.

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

## Wazuh 5 specifics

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

**`EA-OR-DROPPED`** — the Lucene query contains an OR and only the AND-ed terms
were extracted. The converted rule currently detects *less* than the original.

**`EA-NO-TERMS`** — no `field:value` terms could be recognised, so the rule has
no conditions. Probably ranges, wildcards on field names, or nested queries.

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
