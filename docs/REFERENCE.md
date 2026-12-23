# Reference

How the conversions work, what the checker looks for, and how to extend both. The [README](../README.md) is the short version.

- [The Dependencies section](#the-dependencies-section)
- [Parent folding](#parent-folding)
- [What the conversion actually does](#what-the-conversion-actually-does)
- [The checks](#the-checks)
- [Log test](#log-test)
- [Field maps](#field-maps)
- [Domains](#domains)
- [Layout](#layout)
- [Tests](#tests)
- [Security](#security)
- [Limits](#limits)
- [What version 4 changed](#what-version-4-changed)

## The Dependencies section

The part of the output that decides whether a conversion is safe to deploy. Every conversion produces one, sorted into three headings — **must resolve**, **confirm before deploy**, **for your information** — with a stable code you can reference in a ticket.

```
Dependencies (wazuh-xml -> sigma)
5 to resolve, 4 to confirm, 4 for information

Must resolve:
  - [PARENT-UNRESOLVED] a rule depends on a parent that was not in the converted
    input (usually a stock Wazuh rule), so its conditions could not be folded in
    and the converted rule is broader than the original
      check: load the stock ruleset alongside your local rules and convert again,
             or add the parent's conditions to the output by hand
      rules: 130510, 130520, 130521, 130540, 130701
```

Notes are direction-aware: converting *to* Wazuh warns that Sigma's case-insensitive default needs `(?i)`; converting *from* Wazuh warns that the result is now broader than the original. Every code is documented in [DEPENDENCIES.md](../DEPENDENCIES.md), and a test asserts the two never drift apart.

Colour is switched off automatically when the console cannot render ANSI, which is the default on classic Windows PowerShell. `--color always|never` overrides, and `NO_COLOR=1` is respected.

## Parent folding

The correctness problem at the centre of Wazuh → Sigma conversion.

A Wazuh rule is only evaluated after its parent matched, so a rule that says `if_sid 60122` plus one field actually matches *everything 60122 matches* **and** that field. The XML shows you only the second half. Converting it as written produces a Sigma rule far broader than the original — which fails quietly and looks like a faithful translation.

SigmaForge walks the `if_sid`/`if_group` chain and folds the inherited conditions in before writing any flat format.

**Convert resolves parents against the loaded ruleset.** The dependency graph is already an index of every rule by id and group, so Convert looks references up in it rather than asking you to paste the stock ruleset into the conversion input. Load your rules once; every conversion afterwards resolves against them.

```bash
# in the browser: load rules once, then convert as normal
# from the CLI, --context does the same thing:
sigmaforge convert local_rules.xml -t sigma --context /var/ossec/ruleset/rules
```

The difference this makes, on one real rule:

```yaml
# 130601: if_sid 5710, plus a source-IP field
# without the stock ruleset in scope -- matches ANY traffic from the range
detection:
  selection:
    src_ip|re: ^203\.0\.113\.
  condition: selection

# with it -- what the Wazuh rule actually matches
logsource:
  decoder: sshd
detection:
  selection:
    src_ip|re: ^203\.0\.113\.
  keywords:
    - illegal user
    - invalid user
  condition: selection and keywords
```

Resolution is a lookup, not an inference: `if_sid 5710` names exactly one rule, and it is either in scope or it is not. Where a reference is genuinely ambiguous — `if_sid 1002,1003`, or an `if_group` matching many loaded rules — nothing is folded and you get `PARENT-AMBIGUOUS`. The tool does not pick one, because a wrong guess narrows a rule silently.

Rules in the conversion input win over the same id in scope, so an edited local copy is never shadowed by the deployed one.

The graph is consulted in the other direction too: if a rule you are converting has children in the loaded ruleset, `CHILD-DETECTIONS` tells you, because converting a level-0 base rule on its own gives you a match that never alerted in Wazuh either.

Turn folding off with `--no-fold-parents`, or `fold_parents: false` in `config/settings.yml`, if you want to see the rules exactly as written.

## What the conversion actually does

### Sigma → Wazuh 4 XML

The hard part is that **Wazuh ANDs every condition inside a rule and has no OR operator.** A Sigma condition like

```yaml
condition: lolbins and (suspicious_path or parent_office)
```

cannot become one Wazuh rule. SigmaForge parses the condition into a boolean tree, expands it to disjunctive normal form, and emits **one Wazuh rule per disjunct**, sharing a description and group so they read as one detection. The output tells you it did this rather than quietly dropping a branch.

Other decisions worth knowing:

| Sigma | Wazuh 4 | Note |
|---|---|---|
| `field: value` | `<field name="..." type="pcre2">(?i)^value$</field>` | pcre2 everywhere, because `<match>` is OS_Match and `<regex>` is OS_Regex, and neither is PCRE |
| `field\|contains` | unanchored pattern | |
| `not selection` | `negate="yes"` | De Morgan is applied first so `not` only ever wraps a leaf |
| `src_ip\|cidr: 10.0.0.0/8` | `<srcip>` element | non-octet-boundary CIDRs warn and suggest a CDB list |
| keyword list | `<regex type="pcre2">` on the full log | |
| `\| count() by user > 10` + `timeframe` | `frequency=` / `timeframe=` / `<same_field>` | |
| `field\|gt: 5` | warns, emits a placeholder | Wazuh's rule language has no numeric comparison |
| `attack.t1110.001` | `<mitre><id>T1110.001</id>` | tactic tags become groups, not MITRE ids |
| `level: high` | `level="12"` | |

Sigma string matching is case-insensitive by default, so `(?i)` is emitted. A Wazuh pcre2 pattern is case-sensitive without it, which is a common reason a rule reads correctly and never fires.

### Anything → Wazuh 5

A Wazuh 5 rule stands alone, so each one is written out in full:

- **Parents** are folded in. Where a rule has several, they are joined with OR.
- **Exceptions** (a level 0 child that silences its parent) become `not` filters.
- **Fields** are renamed to the Wazuh Common Schema. A name is used only when the 5.0.0 decoders write it.
- **Case** is encoded into the pattern, because Wazuh 5 compares exactly and has no case-insensitive option.
- **The integration** that will see the event is set as `logsource.product`. A wrong one means the rule never runs, so
  confirm the titles in your deployment.

A Wazuh 5 rule sees one event at a time, so a counting rule (`frequency` with `if_matched_sid` or `if_matched_group`)
becomes a bucket-level **alerting monitor**. It counts the findings of the rules it names, per agent and per `same_*`
field, once a minute. Create it with `POST /_plugins/_alerting/monitors` after those rules are loaded. Wazuh 5.0.0 allows
10 monitors until you raise `plugins.alerting.monitor.max_monitors`. A monitor is not written when the counted rule does
not convert, or when the counting rule also tests the event itself or uses `different_*`.

Run `sigmaforge lint` first. A rule that is broken today is broken after the move as well.

### Wazuh 4 XML → Sigma

Two things make this more than a syntax swap: [parent folding](#parent-folding) above, and letter case. A pcre2 pattern without `(?i)` is case-sensitive and Sigma is not, so that rule becomes **broader** than the original unless you say otherwise.

Converted rules get a deterministic UUIDv5 derived from the Wazuh rule id, so re-converting the same rule produces the same id and a rule repository sees an update rather than a duplicate.

## The checks

Findings are `error` (this rule cannot work), `warning` (this rule probably does not do what was intended), or `info`.

| Code | What it catches |
|---|---|
| ID002 | Duplicate rule id — Wazuh loads the last one and drops the first, silently |
| ID004/5 | A local rule using a stock id, with or without `overwrite="yes"` |
| ST004/5 | A rule with no conditions, matching everything its parent matches |
| RF001 | `if_sid` pointing at a rule that is not loaded |
| RE001 | A parent chain that resolves to nothing — the rule is orphaned and never evaluated |
| CR001 | `frequency` with no `timeframe` — it will never correlate |
| CR005 | `if_matched_sid` pointing at a rule that never alerts (level 0 or `noalert`) |
| CR006 | `if_matched_sid` pointing at an intermediate rule whose children do the alerting |
| CR007 | `same_field` on a field the rule never matches on |
| CR008 | A rule counting a group it belongs to, so its own alerts feed its threshold |
| RX002 | A mixed-case pcre2 pattern with no `(?i)` |
| RX004 | A nested quantifier that risks catastrophic backtracking |
| OV001 | Two rules with the same parent and identical conditions — one is unreachable |
| CY001 | A circular `if_sid` dependency |

CR005 and CR006 exist because that failure mode is invisible from the rule itself. A correlation rule counts **alerts**, not matches. Point it at a staging rule that never alerts and the chain stays quiet forever with nothing in any log to tell you why. `if_matched_group` is usually the fix.

## Log test

Three backends, in priority order:

- **socket** — `/var/ossec/queue/sockets/logtest`, the same interface `wazuh-logtest` uses. Only reachable from the manager. Gives real decoder output.
- **api** — the Wazuh RESTful API's `/logtest` endpoint. Works from anywhere with credentials. Set `SIGMAFORGE_API_URL`, `SIGMAFORGE_API_USER`, `SIGMAFORGE_API_PASSWORD`.
- **offline** — matches patterns against the raw line with no Wazuh at all. It ranks partial matches and names the conditions that failed, which is useful for spotting a case mismatch. It knows nothing about decoders, so it cannot answer the question that matters most. Every result is labelled approximate. It stops after 10 seconds, because a pattern such as `(a+)+$` can run for years on one line.

The interface leads with the decoder, not the rule, on purpose: if no decoder claims a line, every rule that reads a decoded field is unreachable, and the rule is not where the problem is.

You can paste a rule into the "rules under test" pane and test it before it goes anywhere near a manager.

## Field maps

Sigma calls a field `CommandLine`. The Wazuh decoder calls it `win.eventdata.commandLine`. Wazuh 5 calls it `process.command_line`. None of these can be derived from the others, so the mapping is data in `config/fieldmaps/*.yml` and engineers extend it without touching Python:

```yaml
name: windows-sysmon
priority: 5
match:
  - {product: windows, service: sysmon}
wazuh:
  if_group: sysmon
  decoder: windows_eventchannel
fields:
  CommandLine: {wazuh: win.eventdata.commandLine, ecs: process.command_line}
```

Shipped maps: Windows EventChannel, Sysmon, Linux, SSHD, Palo Alto, Suricata, Barracuda, and a passthrough fallback. The `wazuh:` block also supplies the `if_sid`/`if_group` anchor so converted rules attach to the right place in the tree instead of being evaluated against every event.

When a conversion hits a field with no mapping it says so and names the field — that is a prompt to add it, not a failure.

## Domains

`config/domains.yml` decides how the Explore page groups rules. First matching pattern wins, so order matters. Editing it takes effect on the next load; no restart.

## Layout

```
sigmaforge/
  collapse.py      merges DNF alternatives that differ in one field's values
  condition.py     Sigma condition parser, quantifier expansion, DNF
  logsources.py    Sigma logsource -> Wazuh anchor resolution
  stock.py         the bundled Wazuh stock ruleset index
  models.py        the intermediate representation every format converts through
  dependencies.py  the Dependencies section: analyst notes per conversion
  inherit.py       folds Wazuh parent-rule conditions into flat formats
  fieldmap.py      Sigma <-> Wazuh <-> ECS field translation
  sigma_io.py      Sigma read and write
  wazuh_xml.py     Wazuh 4 XML read and write
  w5.py            the Wazuh 5 compiler
  migrate.py       a whole ruleset: results, reasons, report
  wazuh5_yaml.py   the old 5.0.0-beta5 engine asset
  elastalert.py    ElastAlert2 rules
  lucene.py        what an ElastAlert2 filter matches
  w5_rules.py      rules that are Wazuh 5 rules already, passed through unchanged
  graph.py         dependency graph, domain classification, blast radius
  lint.py          the checks
  coverage.py, coverage_html.py  ATT&CK coverage and its page
  yamlio.py        reads YAML and text from untrusted files
  logtest.py       socket / API / offline backends
  service.py       converter and workspace orchestration
  api.py           HTTP API
  cli.py           command line
  web/             interface, no dependencies
config/
  settings.yml     ports, id ranges, output group, API credentials
  domains.yml      use-case taxonomy
  w5_fieldmap.yml  Wazuh 4 and Sigma fields in Wazuh 5 names
  w5_fieldmap_derived.yml  the same, read from the 5.0.0 decoders
  w5_rule_overrides.yml  decisions for single rules; put yours in w5_rule_overrides.local.yml
  w5_target_profile.yml  how the tested version behaves, written by tools/w5probe.py
  wcs_fields.json  every field Wazuh 5 accepts
  wazuh5_schema.yml, wazuh5_fields.txt  for the old beta asset
  logsources.yml     Sigma logsource -> Wazuh anchor, read from the stock ruleset
  stock_rules.json.gz  4,486 stock rules, indexed for parent resolution
  fieldmaps/       one file per log source family
tests/             the test suite, with deliberately broken sample rules
tools/             measuring a Wazuh 5 server, rebuilding the stock index
```

Documentation: [SETUP.md](../SETUP.md) to install and run your first conversion, [DEPENDENCIES.md](../DEPENDENCIES.md) for every dependency code, [HANDOVER.md](../HANDOVER.md) for taking the project over.

Every adapter reads and writes `models.Rule`, so adding a format means writing one module and registering it in `service.py` — not six new pairwise converters.

## Tests

```bash
make test
```

`tests/samples/wazuh_local_rules.xml` contains deliberate defects (a silent correlation chain, a missing timeframe, an orphan, a duplicate, a case mismatch) and the tests assert the linter finds each one. Keep it broken.

Other tests keep the documents honest: every note code in the source must be explained in `DEPENDENCIES.md`.

## Security

- Rules, archives and log lines are untrusted input. A broken or hostile file becomes an error in the list. YAML aliases
  that unfold into millions of values, XML entities, oversized archives and runaway patterns are refused or stopped.
- The server sends nothing out, except to the Wazuh API you configure for log tests.
- It listens on `127.0.0.1` unless told otherwise, and has no login. Whoever can reach it can have it read any rule file
  the account running it can read.
- It refuses host names it does not know, so a web page elsewhere cannot reach it through your browser. Addresses,
  `localhost` and names without a dot are always accepted; add others to `SIGMAFORGE_ALLOWED_HOSTS`, separated by commas.

## Limits

- Conversion output is a **draft for review**, not something to load unread. The tool tells you where it had to make a judgement call; read those warnings.
- Sigma aggregations beyond `count() by X > N` are reported, not converted. `| near` has no Wazuh equivalent.
- Base64 and UTF-16 Sigma modifiers are not applied; values are emitted verbatim and flagged.
- The ElastAlert2 reader covers Lucene `query_string` and the `bool`, `term`, `terms`, `match`, `match_phrase`, `wildcard`,
  `prefix`, `regexp`, `range` and `exists` filters. Rule types: `any`, `frequency` (as a monitor), `blacklist` and `whitelist`.
  It does not convert `cardinality`, `change`, `spike`, `new_term`, `flatline` and the metric types, fuzzy searches, or words
  without a field.
- The field map covers the common sources first. A field it does not know is reported, never guessed.
- For Sigma and ElastAlert output, parent folding needs one clear parent. Several possible parents are reported, not guessed. The Wazuh 5 target joins them with OR.
- The loaded ruleset is kept in memory. Restarting clears it, and everyone using one server shares it.
- There is no login. Keep it on your own machine or an internal network.

## What version 4 changed

**A new target: the rules Wazuh 5.0.0 loads.** Wazuh 5 rules are Sigma rules with Wazuh field names, stored through the
Content Manager. Version 3 wrote the engine asset published with 5.0.0-beta5, which 5.0.0 does not load. That format is
still readable (`wazuh5-yaml`) and is marked as old wherever it appears.

**Checked against a running 5.0.0**, not only against its documentation. Generated rules were uploaded and real and
synthetic events run through them, which is how most of the differences in [WAZUH5.md](../WAZUH5.md) were found.

**Migrate**, for a whole ruleset at once, in the browser and as a command.

**A new interface**, with light and dark themes, usable on a phone and by keyboard. One loaded ruleset is shared by all
pages.

**Corrections to earlier versions:**

- The reader gave up on a file when a pattern ended in an escaped backslash (`E:\\`). The stock Sysmon process rules were
  among the files lost. The bundled stock index grew from 4,404 to 4,486 rules.
- Wazuh 4 is case-sensitive only in `type="pcre2"` patterns. Version 3 said it always is.
- The checker no longer reports Wazuh's own rules, `overwrite="yes"` as a duplicate, or rules of one group as a loop.
- Exporting a loaded Sigma ruleset no longer changes it, and a failed load no longer clears it.

On Wazuh's stock ruleset, 1,294 of the 3,808 rules that can alert convert (34.0%), or 60.8% of those Wazuh 5.0.0 can
express.
