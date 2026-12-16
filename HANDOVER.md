# Handover

For whoever maintains SigmaForge after the person who set it up has moved on.

## Getting it running in 5 minutes

```bash
git clone <repo> && cd sigmaforge
make setup && source .venv/bin/activate
make test                                    # all green
sigmaforge lint tests/samples/wazuh_local_rules.xml
```

That last command should report 4 errors and 6 warnings against a sample file that is **deliberately broken**. If it reports zero, something is wrong with the install, not with the sample.

Then start the interface:

```bash
sigmaforge serve            # http://127.0.0.1:8787
```

If you are installing rather than maintaining, [SETUP.md](SETUP.md) is the
step-by-step version of the above, written for someone new to the project.

## Deciding where to run it

| Where | Log test quality | Notes |
|---|---|---|
| On the Wazuh manager | Full — real decoders, real rule tree | Only place the logtest socket is reachable |
| Staging VM + Wazuh API | Full | Needs API credentials; the usual choice |
| Anywhere, no Wazuh | Pattern matching only | Convert and Check still work completely |

Migrate, Convert, Explore and Check never need a live Wazuh. Only Log test does.

## First-week configuration

In the order you will need them.

**`config/settings.yml`** — set `local_id_range` to whatever block your SOC has reserved. The linter uses it to decide whether a rule id is out of bounds, and the converter allocates from it. The default is `[130000, 149999]`.

**`config/fieldmaps/*.yml`** — every log source you onboard needs a field map, or converted rules will carry Sigma's field names into Wazuh where the decoder does not produce them. Adding one:

1. Run a real log through Log test and note the decoded field names.
2. Copy an existing map as a starting point.
3. Fill in `match:` (which logsources claim it), `wazuh:` (the `if_sid`/`if_group` anchor), and `fields:`.
4. Convert a Sigma rule for that source and confirm the output uses the decoder's names.

**`config/w5_fieldmap.yml`** — Wazuh 4 and Sigma fields in Wazuh 5 names. Add a name only after you have seen the 5.x decoder write it; the file refuses names Wazuh 5 does not know.

**`config/w5_rule_overrides.local.yml`** — your decisions about single rules, each with its reason. It is read after the shipped file and is not part of a release.

## The Wazuh 4 → 5 migration, in order

1. `sigmaforge lint` on the local rules, and fix what it flags. A chain that is silent today stays silent.
2. `sigmaforge migrate wazuh-rules.tar.gz -o out/ --alerts alerts.json`, with both rule folders in the archive. Read `out/REPORT.md`.
3. Work through the rules that alert most and do not convert. For "not mapped yet", add the field and run again. For "not possible", decide now what replaces the detection: counting rules are usually the largest loss.
4. On the Wazuh 5 server, raise `plugins.security_analytics.max_rules_per_detector` if the report asks for it, and enable the integrations it names.
5. Run `python tools/w5probe.py` against that server if it is not 5.0.0. It measures how the version treats missing fields and similar cases, and the compiler uses the answer.
6. Load a few rules into the draft space and promote them to test, then to custom.
7. Create their detector: Ruleset management > Detectors > Create detector, with space Custom, your integration, its rules, and the index `wazuh-events-v5-<category>` the events are written to. Wazuh creates none for custom rules, and without one they never alert. Through the API, name each rule by the id returned when it was created; the id shown by the rule search is refused.
8. Send a known event and confirm one finding. Then load the rest, with at most 50 rules in each detector unless you raised the limit.
9. Keep Wazuh 4 running beside it until each important rule has fired on both.

Expect more alerts than before: Wazuh 5 alerts for the parent and the child, where Wazuh 4 showed the child. `--child-alerts deepest` avoids it.

When a new Wazuh 5 version comes out, re-check [WAZUH5.md](WAZUH5.md). It lists the behaviour the compiler depends on and where each item was measured.

## If something breaks

**The tree is full of unresolved references.** Expected when only local rules are loaded — `if_sid: 5700` points into the stock ruleset. Load `/var/ossec/ruleset/rules` alongside your local rules.

**Log test says "offline".** Either the container cannot see `/var/ossec/queue/sockets/logtest` (bind-mount it, or run on the manager) or the API credentials are unset. Check `GET /api/health`.

**A converted rule does not fire on the manager.** In this order: does a decoder claim the log (Log test, look at the decoder line first)? Does the decoder produce the field the rule matches on? Does the case match? Is the `if_sid` parent actually firing? That sequence resolves most of them.

**"unmapped fields" after a conversion.** The field map for that logsource is incomplete. The rule was still emitted, with Sigma's field name passed through — it will not match until you add the mapping.

**A conversion warns about N alternatives.** Working as intended. Wazuh cannot express OR inside a rule, so the tool emitted one rule per branch. Review them; sometimes one branch is not worth keeping.

**Converted Sigma rules look too broad.** Read the Dependencies section for `PARENT-UNRESOLVED`. A Wazuh rule inherits its parent's conditions through `if_sid`, and the parent is usually a stock rule that is not loaded. Load `/var/ossec/ruleset/rules` (or pass `--context` on the command line) and the parents resolve. All pages share the loaded ruleset.

## Extending it

**A new output format** — write a module with `load_x()` and `dump_x()` against `models.Rule`, register it in `service.py`'s `read`/`write` and in `FORMATS`. Nothing else changes; the graph, linter and UI work off the model.

**A new check** — add a `_check_*` function in `lint.py`, call it from `lint()`, give it a code prefix. Add a defective rule to `tests/samples/wazuh_local_rules.xml` and a test asserting the code fires. That sample file is the regression suite; keep it broken.

**A new dependency note** — add a `c.add(...)` call in the relevant direction function in `dependencies.py` (`_from_wazuh_xml`, `_to_sigma`, and so on), then document the code in `DEPENDENCIES.md`. A test compares the two lists, so an undocumented code fails the build. Codes raised in `w5.py` are documented and tested the same way. Give every note a `detail` line saying *how* to check it — a note the analyst cannot act on is noise, and noise is what makes people stop reading the section.

**A new domain** — edit `config/domains.yml`. First match wins, so put specific patterns above general ones.

## What to be careful about

The converter's output is a **draft**. It handles the mechanical translation and is explicit about where it had to make a judgement call, but a rule that converts cleanly can still be wrong for your environment. Read the warnings, run Log test, then deploy.

Anything the tool cannot express, it warns about rather than dropping. If you find a case where it silently loses a condition, that is a bug worth fixing immediately — silent loss is the one failure mode this tool exists to prevent.
