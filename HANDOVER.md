# Handover

For whoever maintains SigmaForge after the person who set it up has moved on.

## Getting it running in 5 minutes

```bash
git clone <repo> && cd sigmaforge
make setup && source .venv/bin/activate
make test                                    # 77 tests, should be green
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

Convert, Explore and Check never need a live Wazuh. Only Log test does.

## First-week configuration

Three files, in the order you will need them.

**`config/settings.yml`** — set `local_id_range` to whatever block your SOC has reserved. The linter uses it to decide whether a rule id is out of bounds, and the converter allocates from it. The default is `[130000, 149999]`.

**`config/fieldmaps/*.yml`** — every log source you onboard needs a field map, or converted rules will carry Sigma's field names into Wazuh where the decoder does not produce them. Adding one:

1. Run a real log through Log test and note the decoded field names.
2. Copy an existing map as a starting point.
3. Fill in `match:` (which logsources claim it), `wazuh:` (the `if_sid`/`if_group` anchor), and `fields:`.
4. Convert a Sigma rule for that source and confirm the output uses the decoder's names.

**`config/wazuh5_schema.yml`** — leave alone until you actually have a 5.x build to test against. Then diff one shipped rule asset against SigmaForge's output and adjust the keys.

## The Wazuh 4 → 5 migration, in order

1. `sigmaforge lint /var/ossec/etc/rules --fail-on error` and fix everything it flags. Migrating a broken chain gives you a broken chain in a new format.
2. `sigmaforge graph /var/ossec/etc/rules` and read the tree. Anything showing as an unresolved reference is a rule depending on the stock ruleset — load `/var/ossec/ruleset/rules` alongside to see the full picture.
3. `sigmaforge convert /var/ossec/etc/rules/local_rules.xml -t wazuh5-yaml -o out/ --deps-out out/migration-notes.md`
4. Work through the Dependencies section. Three categories will not migrate automatically and the tool marks each one:
   - `PARENT-W5` — rules whose conditions came entirely from `if_sid`. Wazuh 5 has no rule inheritance (its `parents` list chains decoders), so the parent's conditions must be written into the child's `check` by hand.
   - `CORR-W5` — correlation rules. `frequency`/`timeframe`/`if_matched_sid` are preserved in `metadata.documentation` but must be rebuilt as 5.x stateful assets. Plan for this being the hard part, not the last part.
   - `MATCH-REGEX-RE2` — patterns using lookaround or backreferences. The 5.x `regex_match` helper is RE2 and rejects them at load time. Rewrite before cutover, not during it.
5. Re-verify the asset shape. Beta5 publishes no rule schema, so SigmaForge extrapolates from the decoder contract. Export one shipped rule asset from whatever build you pin, diff it against the output, and correct `config/wazuh5_schema.yml`. Then re-run `make test` — two tests assert the emitted assets satisfy the contract and that every normalize target exists in `config/wazuh5_fields.txt`.
6. Load into a 5.x staging manager and re-test each rule with Log test against the same sample logs you used on 4.x.

Do not skip step 1. The most common migration failure is carrying a chain that was already silent on 4.x and blaming the new engine for it.

## If something breaks

**The tree is full of unresolved references.** Expected when only local rules are loaded — `if_sid: 5700` points into the stock ruleset. Load `/var/ossec/ruleset/rules` alongside your local rules.

**Log test says "offline".** Either the container cannot see `/var/ossec/queue/sockets/logtest` (bind-mount it, or run on the manager) or the API credentials are unset. Check `GET /api/health`.

**A converted rule does not fire on the manager.** In this order: does a decoder claim the log (Log test, look at the decoder line first)? Does the decoder produce the field the rule matches on? Does the case match? Is the `if_sid` parent actually firing? That sequence resolves most of them.

**"unmapped fields" after a conversion.** The field map for that logsource is incomplete. The rule was still emitted, with Sigma's field name passed through — it will not match until you add the mapping.

**A conversion warns about N alternatives.** Working as intended. Wazuh cannot express OR inside a rule, so the tool emitted one rule per branch. Review them; sometimes one branch is not worth keeping.

**Converted Sigma rules look too broad.** Read the Dependencies section for `PARENT-UNRESOLVED`. A Wazuh rule inherits its parent's conditions through `if_sid`, and the parent is usually a stock rule that is not loaded. Load `/var/ossec/ruleset/rules` under Explore (or pass `--context` on the CLI) and the parents resolve. Convert and Explore share one index — that is the point of loading the ruleset once per session.

## Extending it

**A new output format** — write a module with `load_x()` and `dump_x()` against `models.Rule`, register it in `service.py`'s `read`/`write` and in `FORMATS`. Nothing else changes; the graph, linter and UI work off the model.

**A new check** — add a `_check_*` function in `lint.py`, call it from `lint()`, give it a code prefix. Add a defective rule to `tests/samples/wazuh_local_rules.xml` and a test asserting the code fires. That sample file is the regression suite; keep it broken.

**A new dependency note** — add a `c.add(...)` call in the relevant direction function in `dependencies.py` (`_from_wazuh_xml`, `_to_sigma`, and so on), then document the code in `DEPENDENCIES.md`. A test asserts the two lists match exactly, so an undocumented code fails the build. Give every note a `detail` line saying *how* to check it — a note the analyst cannot act on is noise, and noise is what makes people stop reading the section.

**A new domain** — edit `config/domains.yml`. First match wins, so put specific patterns above general ones.

## What to be careful about

The converter's output is a **draft**. It handles the mechanical translation and is explicit about where it had to make a judgement call, but a rule that converts cleanly can still be wrong for your environment. Read the warnings, run Log test, then deploy.

Anything the tool cannot express, it warns about rather than dropping. If you find a case where it silently loses a condition, that is a bug worth fixing immediately — silent loss is the one failure mode this tool exists to prevent.
