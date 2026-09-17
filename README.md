# SigmaForge

Rule conversion, dependency mapping and breakage analysis for Wazuh.

Four jobs, one tool:

1. **Convert** rules between Sigma YAML, Wazuh 4 XML, Wazuh 5 engine YAML and ElastAlert2 — in any direction. The main path is our own local rules to Sigma and back.
2. **Read the Dependencies section** for every conversion: what the tool changed, what you must confirm, and what it could not convert at all. See [DEPENDENCIES.md](DEPENDENCIES.md).
3. **Explore** a loaded ruleset as a dependency tree grouped by use-case domain, so an L2/L3 analyst can see what feeds what.
4. **Check** rules for the defects that silently take detections offline, and test them against a raw log with Wazuh's own logtest engine.

Everything works from a browser, a terminal, or a CI job. No external network access is required at runtime — no CDN, no webfonts, no telemetry.

**New here?** [SETUP.md](SETUP.md) is a step-by-step install and first-conversion walkthrough written for an analyst who has not seen this project before. The rest of this file assumes you are already running.

---

## Running it

### Docker (recommended for staging)

```bash
cp .env.example .env        # fill in the Wazuh API URL and credentials
docker compose up -d --build
```

Open <http://127.0.0.1:8787>.

The compose file bind-mounts `./config` so field maps can be edited without rebuilding, and mounts the manager's rule directories read-only so the Explore tab can load them by path. Drop those two volume lines if you are running off-manager.

### Directly on the manager

```bash
make setup
source .venv/bin/activate
sigmaforge serve --port 8787
```

Running on the manager itself is the only way to reach `/var/ossec/queue/sockets/logtest`, which gives the fastest and most accurate log tests. The rail at the bottom-left shows which engine is live: **manager**, **api**, or **offline**.

### Command line

```bash
sigmaforge convert rules/sigma/ssh_brute.yml -t wazuh-xml -o out/local_rules.xml
sigmaforge convert /var/ossec/etc/rules/local_rules.xml -t wazuh5-yaml -o out/wazuh5/
sigmaforge lint /var/ossec/etc/rules --fail-on error
sigmaforge graph /var/ossec/etc/rules --domain "Authentication"
sigmaforge graph /var/ossec/etc/rules --rule 130500      # blast radius
sigmaforge logtest 'Sep 8 09:14:22 gw sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2'

sigmaforge deps local_rules.xml -t sigma                 # just the notes
sigmaforge convert local_rules.xml -t sigma --deps-out notes.md
```

`lint` exits non-zero when it finds an error, and `convert --fail-on-blocker` exits non-zero when a conversion raises a blocking dependency. Both are usable as pre-merge checks on `local_rules.xml`:

```yaml
- run: sigmaforge lint rules/ --fail-on error
- run: sigmaforge convert rules/local_rules.xml -t sigma -o /dev/null --fail-on-blocker
```

---

## What version 3 changed

Version 3 was built by running real corpora through version 2 rather than by
adding features: 2,986 rules from the upstream SigmaHQ repository, all 4,285
rules of the Wazuh stock ruleset, 413 ElastAlert rules, and a local
ruleset. Every change below is a defect that corpus found.

**Rules are now anchored.** Sigma carries no parent, so v2 emitted rules with
no `if_sid`/`if_group` -- evaluated against every event from every agent, which
is unusable at scale. `config/logsources.yml` maps a Sigma logsource to the
stock rule that already decodes that source (`category: process_creation` to
`if_group sysmon_event1`, `service: security` to `if_sid 60001`), for 46 log
sources. 97.7% of emitted rules are now anchored. The anchors were read out of
the stock ruleset, including its inconsistency: events 1-9 are `sysmon_event1`,
events 10 and up are `sysmon_event_10`.

**Value-level OR no longer explodes.** One upstream rule converted to **414
Wazuh rules** because DNF split a 69-entry keyword list into one rule per
entry. Wazuh expresses that natively as `a|b|c`, which the stock ruleset does
itself. `collapse.py` merges alternatives differing in only one field's
values; that rule is now 2 rules and the corpus worst case fell from 414 to 24.

**Field coverage went from 71.5% to 90.7%.** SigmaHQ keys on `category`; the
field maps keyed on `service: sysmon`, so they almost never matched. Rebuilt
around the 9,317 field references actually present in the corpus.

**The parser can now read Wazuh's own ruleset.** 16 of the 163 stock files
crashed on `frequency="$MS_FREQ"` -- Wazuh rule variables, unsupported -- and
those included `win-security`, `win-sysmon` and `win-system`. A 17th file
contains genuinely invalid XML (`\<\w+\>` unescaped in element text); Wazuh's
loader tolerates it, strict parsers do not. Both handled: 163/163 files,
4,285 rules, no errors.

**The stock ruleset ships with the tool.** 4,285 rules indexed to what
resolution needs, 119 KB gzipped, loaded lazily. Parent folding works with no
setup, and the linter can answer "does rule 60001 alert on its own?" without
being pointed at `/var/ossec/ruleset/rules` -- which is the whole of the
silent-correlation check. On that local ruleset this took `PARENT-UNRESOLVED`
from 48 rules to 10. Your own loaded rules always outrank it, because
`overwrite="yes"` exists precisely so deployed behaviour differs from what
shipped.

Throughput is about 440 rules/second.

---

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

Notes are direction-aware: converting *to* Wazuh warns that Sigma's case-insensitive default needs `(?i)`; converting *from* Wazuh warns that the result is now broader than the original. Every code is documented in [DEPENDENCIES.md](DEPENDENCIES.md), and a test asserts the two never drift apart.

Colour is switched off automatically when the console cannot render ANSI, which is the default on classic Windows PowerShell. `--color always|never` overrides, and `NO_COLOR=1` is respected.

---

## Parent folding

The correctness problem at the centre of Wazuh → Sigma conversion.

A Wazuh rule is only evaluated after its parent matched, so a rule that says `if_sid 60122` plus one field actually matches *everything 60122 matches* **and** that field. The XML shows you only the second half. Converting it as written produces a Sigma rule far broader than the original — which fails quietly and looks like a faithful translation.

SigmaForge walks the `if_sid`/`if_group` chain and folds the inherited conditions in before writing any flat format.

**Convert resolves parents against whatever Explore has loaded.** The dependency graph is already an index of every rule by id and group, so Convert looks references up in it rather than asking you to paste the stock ruleset into the conversion input. Load your rules once; every conversion afterwards resolves against them.

```bash
# in the UI: load rules under Explore, then convert as normal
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

---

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

Sigma string matching is case-insensitive by default, so `(?i)` is emitted. Wazuh's is not — that asymmetry is behind a large share of rules that read correctly and never fire.

### Wazuh 4 XML → Wazuh 5 YAML

This is the migration path. The Wazuh 5 engine's `check` does support `OR`, so rules that Wazuh 4 needed several copies of collapse back into one asset — the one place migration makes a ruleset smaller.

The output follows the asset contract published in **wazuh/wazuh `v5.0.0-beta5`**, read from the repository rather than assumed. Verified against `src/engine/ruleset/schemas/wazuh-decoders.json` and the engine helper descriptions:

| | |
|---|---|
| Required keys | `id`, `enabled`, `metadata`, `name` |
| `name` | exactly three parts — `rule/<name>/<version>` |
| `metadata` | rejects unknown keys; only title, description, author, compatibility, date, documentation, modified, references, supports |
| `check` | a checklist of single-key `{field: condition}` objects, **or** an expression string with `$field` refs and `AND`/`OR`/`NOT` |
| conditions | helper calls — `string_equal`, `contains`, `starts_with`, `ends_with`, `regex_match`, `ip_cidr_match(subnet, mask)`, `number_greater` … |
| `normalize[].map` | a **list** of single-key objects, not a mapping |
| field names | validated against the 2,409 names in `config/wazuh5_fields.txt`, extracted from the same beta. Note that `wazuh.rule.*` does **not** exist — rule metadata lives under `rule.*`, and `rule.sigma_id`, `rule.tags` and `rule.uuid` are first-class |

**Read this before trusting the output.** Beta5 ships JSON schemas for decoders, filters and outputs but **not for rules**, so the rule asset shape above is the decoder contract applied to rules. It is a well-founded extrapolation, not a specification. That is why it lives in `config/wazuh5_schema.yml` rather than in Python: when you pin a 5.x build in staging, export one shipped asset, diff it against SigmaForge's output, and edit the YAML. Every Wazuh 5 conversion says so via `SCHEMA-W5-BETA`.

Three structural gaps the converter flags rather than papers over:

- **`if_sid` has no Wazuh 5 equivalent.** The engine's `parents` list chains *decoders*, not rules. A 4.x rule whose conditions all came from its parent converts to an asset with nothing to match on; those get an explicit `~wazuh.rule.parent` marker and a warning naming the parent, so they cannot be loaded by accident.
- **Correlation moves out of the rule.** `frequency`, `timeframe`, `if_matched_sid` and `same_field` are preserved in `metadata.documentation` — metadata rejects custom keys, so provenance is prose — because the 5.x engine models this as a separate stateful asset. They will not fire from the converted file alone.
- **`regex_match` is RE2, not PCRE2.** No backreferences, no lookaround. Any 4.x pattern using `(?=`, `(?!`, `(?<=` or `\1` is rejected by the engine at load time, so the converter flags them before you migrate rather than during cutover.

Run `sigmaforge lint` on the 4.x ruleset **before** migrating. Migrating a broken chain gives you a broken chain in a new format.

### Wazuh 4 XML → Sigma

The main path for us: turning our local rules into portable Sigma. Two things make this more than a syntax swap — [parent folding](#parent-folding) above, and the fact that Wazuh is case-sensitive while Sigma is not, so the converted rule is **broader** than the original unless you say otherwise.

Converted rules get a deterministic UUIDv5 derived from the Wazuh rule id, so re-converting the same rule produces the same id and a rule repository sees an update rather than a duplicate.

---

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
| RX002 | A mixed-case pattern with no `(?i)` |
| RX004 | A nested quantifier that risks catastrophic backtracking |
| OV001 | Two rules with the same parent and identical conditions — one is unreachable |
| CY001 | A circular `if_sid` dependency |

CR005 and CR006 exist because that failure mode is invisible from the rule itself. A correlation rule counts **alerts**, not matches. Point it at a staging rule that never alerts and the chain stays quiet forever with nothing in any log to tell you why. `if_matched_group` is usually the fix.

---

## Log test

Three backends, in priority order:

- **socket** — `/var/ossec/queue/sockets/logtest`, the same interface `wazuh-logtest` uses. Only reachable from the manager. Gives real decoder output.
- **api** — the Wazuh RESTful API's `/logtest` endpoint. Works from anywhere with credentials. Set `SIGMAFORGE_API_URL`, `SIGMAFORGE_API_USER`, `SIGMAFORGE_API_PASSWORD`.
- **offline** — matches patterns against the raw line with no Wazuh at all. It ranks partial matches and names the conditions that failed, which is useful for spotting a case mismatch. It knows nothing about decoders, so it cannot answer the question that matters most. Every result is labelled approximate.

The interface leads with the decoder, not the rule, on purpose: if no decoder claims a line, every rule that reads a decoded field is unreachable, and the rule is not where the problem is.

You can paste a rule into the "rules under test" pane and test it before it goes anywhere near a manager.

---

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

`config/domains.yml` decides how the Explore tab groups rules. First matching pattern wins, so order matters. Editing it takes effect on the next load; no restart.

---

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
  wazuh5_yaml.py   Wazuh 5 engine assets
  elastalert.py    ElastAlert2 rules
  graph.py         dependency graph, domain classification, blast radius
  lint.py          the checks
  logtest.py       socket / API / offline backends
  service.py       converter and workspace orchestration
  api.py           HTTP API
  cli.py           command line
  web/             interface, no dependencies
config/
  settings.yml     ports, id ranges, output group, API credentials
  domains.yml      use-case taxonomy
  wazuh5_schema.yml  the Wazuh 5 asset shape
  wazuh5_fields.txt  field names the 5.x engine knows, from v5.0.0-beta5
  logsources.yml     Sigma logsource -> Wazuh anchor, read from the stock ruleset
  stock_rules.json.gz  4,285 stock rules, indexed for parent resolution
  fieldmaps/       one file per log source family
tests/             77 tests, including deliberately broken sample rules
```

Documentation: [SETUP.md](SETUP.md) to install and run your first conversion, [DEPENDENCIES.md](DEPENDENCIES.md) for every dependency code, [HANDOVER.md](HANDOVER.md) for taking the project over.

Every adapter reads and writes `models.Rule`, so adding a fifth format means writing one module and registering it in `service.py` — not six new pairwise converters.

## Tests

```bash
make test
```

`tests/samples/wazuh_local_rules.xml` contains deliberate defects (a silent correlation chain, a missing timeframe, an orphan, a duplicate, a case mismatch) and the tests assert the linter finds each one. Keep it broken.

Two tests exist to stop documentation drifting from behaviour: one asserts every emitted Wazuh 5 asset satisfies the beta5 contract (required keys, three-part name, allowed metadata keys, list-shaped `normalize[].map`, field names present in the shipped schema), and one asserts every dependency code in `dependencies.py` is documented in `DEPENDENCIES.md` and vice versa. The second one caught a missing entry the first time it ran.

## Limits

- Conversion output is a **draft for review**, not something to load unread. The tool tells you where it had to make a judgement call; read those warnings.
- Sigma aggregations beyond `count() by X > N` are reported, not converted. `| near` has no Wazuh equivalent.
- Base64 and UTF-16 Sigma modifiers are not applied; values are emitted verbatim and flagged.
- The ElastAlert2 reader handles AND-ed `field:value` terms. A query with `OR` is read partially and says so.
- Reading Wazuh 5 YAML back into Sigma is best-effort. Checklist-form assets convert cleanly; expression-string checks are read as one opaque condition and flagged.
- The Wazuh 5 **rule** asset shape is extrapolated from the decoder contract, because beta5 does not publish a rule schema. Diff against a shipped asset before relying on it.
- Parent folding resolves a single unambiguous parent. An `if_sid` listing several ids, or an `if_group` matching several loaded rules, is reported rather than guessed at.
- The workspace is in-process and not persisted. Restarting clears it.
