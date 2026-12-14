# SigmaForge

Moves Wazuh 4 rules to Wazuh 5, and converts between Wazuh, Sigma and ElastAlert2.

1. **Migrate** a whole ruleset to Wazuh 5: what carries over, what does not and why, and the rules ready to load.
2. **Convert** single rules between Wazuh 4 XML, Sigma and ElastAlert2, and from any of them to Wazuh 5.
3. **Explore** a ruleset as a tree: which rule depends on which, and what breaks if you change one.
4. **Check** Wazuh 4 rules for mistakes that silently switch a detection off.
5. **Test** a log line against the rules, with Wazuh's own engine when one is reachable.

It runs in a browser, a terminal or a CI job. Nothing is sent anywhere: no CDN, no web fonts, no telemetry.

> **Status: 4.0.0rc2, a release candidate.** Converted rules pass the rule test of a Wazuh 5.0.0 lab server. A live
> finding from a rule in a custom space has not been shown yet, so keep Wazuh 4 running until you have seen one.

| Read | For |
|---|---|
| [Manual (PDF)](docs/SigmaForge-Manual.pdf) | Every page and command, with screenshots |
| [SETUP.md](SETUP.md) | Install and a first migration, step by step |
| [DEPENDENCIES.md](DEPENDENCIES.md) | What each note the tool prints means |
| [WAZUH5.md](WAZUH5.md) | What was verified about Wazuh 5 itself |
| [HANDOVER.md](HANDOVER.md) | Maintaining the project |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |

---

## Start it

Python 3.10 or newer is needed.

Linux and macOS:

```bash
git clone https://github.com/albab-42/sigmaforge.git && cd sigmaforge
make setup && source .venv/bin/activate
sigmaforge serve                 # http://127.0.0.1:8787
```

Windows PowerShell:

```powershell
git clone https://github.com/albab-42/sigmaforge.git; cd sigmaforge
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
sigmaforge serve
```

Or with Docker: `cp .env.example .env && docker compose up -d --build`.

## Migrate a ruleset

Collect both rule folders from the manager, so parents and exceptions resolve against your version of the stock rules:

```bash
sudo tar czf wazuh-rules.tar.gz -C / var/ossec/ruleset/rules var/ossec/etc/rules
```

Drop the archive on the Migrate page, or:

```bash
sigmaforge migrate wazuh-rules.tar.gz -o out/
sigmaforge migrate wazuh-rules.tar.gz -o out/ --alerts alerts.json     # also weigh by real alerts
```

`out/` holds `rules/*.yml`, `content-manager-payloads.json` for the Wazuh 5 API, `coverage.csv` with one line per rule,
and `REPORT.md`. Every rule gets one result:

| Result | Meaning |
|---|---|
| Converts | Written to `rules/`. |
| Not mapped yet | Wazuh 5 could express it, SigmaForge does not know how yet. Usually a field name you can add. |
| Not possible | Wazuh 5.0.0 has nothing for it: counting rules, CDB lists, sources without a decoder. |
| Broken in Wazuh 4 | The rule cannot work today either. |
| Never alerts | Level 0 or `noalert`. Carried into the rules under it, not counted. |

Two percentages are shown: converted out of all rules that can alert, and converted out of those Wazuh 5 can express.
Weighing by alerts often says more than either, since a few rules usually raise most alerts. In the browser the alerts
file is counted locally and not uploaded.

A rule that cannot be converted faithfully is not written. It is listed with the reason instead.

### Before you rely on the result

- **Wazuh 5.0.0 refuses a detector with more than 50 rules**, and that integration then raises nothing. The report names
  the integrations over the limit and the setting to raise.
- **Most integrations ship switched off.** The report lists the ones your rules need.
- **Parents alert too.** Where a parent and its child both match, Wazuh 4 shows one alert and Wazuh 5 shows both.
  `--child-alerts deepest` keeps the Wazuh 4 behaviour.
- **Send one known event through your own Wazuh 5 and look for the finding.** The compiler was developed
  against a 5.0.0 lab server using its rule test endpoint. Whether your deployment turns a match from a custom rule
  into a finding is not proven here: on the lab server, rules in the custom space got no detector by themselves.

## Command line

```bash
sigmaforge convert rule.yml -t wazuh-xml -o local_rules.xml
sigmaforge convert local_rules.xml -t wazuh5 -o rules5.yml
sigmaforge convert local_rules.xml -t sigma --deps-out notes.md
sigmaforge deps local_rules.xml -t wazuh5                 # only the notes
sigmaforge lint /var/ossec/etc/rules --fail-on error
sigmaforge graph /var/ossec/etc/rules --rule 130500       # what depends on it
sigmaforge logtest 'Sep 8 09:14:22 gw sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2'
```

`lint --fail-on error`, `convert --fail-on-blocker` and `migrate` (when a file could not be read) exit non-zero, so they
work as checks before a merge.

---

## What version 4 changed

**A new target: the rules Wazuh 5.0.0 loads.** Wazuh 5 rules are Sigma rules with Wazuh field names, stored through the
Content Manager. Version 3 wrote the engine asset published with 5.0.0-beta5, which 5.0.0 does not load. That format is
still readable (`wazuh5-yaml`) and is marked as old wherever it appears.

**Checked against a running 5.0.0**, not only against its documentation. Generated rules were uploaded and real and
synthetic events run through them, which is how most of the differences in [WAZUH5.md](WAZUH5.md) were found.

**Migrate**, for a whole ruleset at once, in the browser and as a command.

**A new interface**, with light and dark themes, usable on a phone and by keyboard. One loaded ruleset is shared by all
pages.

**Corrections to earlier versions:**

- The reader gave up on a file when a pattern ended in an escaped backslash (`E:\\`). The stock Sysmon process rules were
  among the files lost. The bundled stock index grew from 4,404 to 4,486 rules.
- Wazuh 4 is case-sensitive only in `type="pcre2"` patterns. Version 3 said it always is.
- The checker no longer reports Wazuh's own rules, `overwrite="yes"` as a duplicate, or rules of one group as a loop.
- Exporting a loaded Sigma ruleset no longer changes it, and a failed load no longer clears it.

On Wazuh's stock ruleset, 1,265 of the 3,808 rules that can alert convert (33.2%), or 59.6% of those Wazuh 5.0.0 can
express.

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

Sigma string matching is case-insensitive by default, so `(?i)` is emitted. A Wazuh pcre2 pattern is case-sensitive without it, which is a common reason a rule reads correctly and never fires.

### Anything → Wazuh 5

A Wazuh 5 rule stands alone, so each one is written out in full:

- **Parents** are folded in. Where a rule has several, they are joined with OR.
- **Exceptions** (a level 0 child that silences its parent) become `not` filters.
- **Fields** are renamed to the Wazuh Common Schema. A name is used only when the 5.0.0 decoders write it.
- **Case** is encoded into the pattern, because Wazuh 5 compares exactly and has no case-insensitive option.
- **The integration** that will see the event is set as `logsource.product`. A wrong one means the rule never runs, so
  confirm the titles in your deployment.

Counting rules do not convert: a Wazuh 5 rule sees one event at a time. Writing only the base match would alert on every
event instead of at the threshold, so they are listed, not written.

Run `sigmaforge lint` first. A rule that is broken today is broken after the move as well.

### Wazuh 4 XML → Sigma

Two things make this more than a syntax swap: [parent folding](#parent-folding) above, and letter case. A pcre2 pattern without `(?i)` is case-sensitive and Sigma is not, so that rule becomes **broader** than the original unless you say otherwise.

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
| RX002 | A mixed-case pcre2 pattern with no `(?i)` |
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

`config/domains.yml` decides how the Explore page groups rules. First matching pattern wins, so order matters. Editing it takes effect on the next load; no restart.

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
  w5.py            the Wazuh 5 compiler
  migrate.py       a whole ruleset: results, reasons, report
  wazuh5_yaml.py   the old 5.0.0-beta5 engine asset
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

Documentation: [SETUP.md](SETUP.md) to install and run your first conversion, [DEPENDENCIES.md](DEPENDENCIES.md) for every dependency code, [HANDOVER.md](HANDOVER.md) for taking the project over.

Every adapter reads and writes `models.Rule`, so adding a format means writing one module and registering it in `service.py` — not six new pairwise converters.

## Tests

```bash
make test
```

`tests/samples/wazuh_local_rules.xml` contains deliberate defects (a silent correlation chain, a missing timeframe, an orphan, a duplicate, a case mismatch) and the tests assert the linter finds each one. Keep it broken.

Other tests keep the documents honest: every note code in the source must be explained in `DEPENDENCIES.md`.

## Limits

- Conversion output is a **draft for review**, not something to load unread. The tool tells you where it had to make a judgement call; read those warnings.
- Sigma aggregations beyond `count() by X > N` are reported, not converted. `| near` has no Wazuh equivalent.
- Base64 and UTF-16 Sigma modifiers are not applied; values are emitted verbatim and flagged.
- The ElastAlert2 reader handles AND-ed `field:value` terms. A query with `OR` is read partially and says so.
- The field map covers the common sources first. A field it does not know is reported, never guessed.
- For Sigma and ElastAlert output, parent folding needs one clear parent. Several possible parents are reported, not guessed. The Wazuh 5 target joins them with OR.
- The loaded ruleset is kept in memory. Restarting clears it, and everyone using one server shares it.
- There is no login. Keep it on your own machine or an internal network.
