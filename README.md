<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg">
  <img src="docs/images/banner-light.svg" alt="SigmaForge: move Wazuh 4 rules to Wazuh 5, and see what does not carry over" width="100%">
</picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-4.0.0rc11-00796d?style=flat-square" alt="version: 4.0.0rc11">
  <img src="https://img.shields.io/badge/tested%20on-Wazuh%205.0.0-00796d?style=flat-square" alt="tested on: Wazuh 5.0.0">
  <img src="https://img.shields.io/badge/python-3.10%2B-51605e?style=flat-square" alt="python: 3.10+">
  <img src="https://img.shields.io/badge/licence-GPL%20v2-51605e?style=flat-square" alt="licence: GPL v2">
  <img src="https://img.shields.io/badge/telemetry-none-51605e?style=flat-square" alt="telemetry: none">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/SigmaForge-Manual.pdf">Manual (PDF)</a> ·
  <a href="docs/REFERENCE.md">Reference</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

SigmaForge manages and converts detection rules. It lets you add, change, disable and delete Wazuh rules with a check
before every change, and tells you when a conversion would change what a rule detects. It runs on your own machine, in a
browser, a terminal or a CI job. Your rules are not sent anywhere.

> [!NOTE]
> ***Disclaimer**: This project is independently developed and maintained by its author. It is not an official Wazuh project, nor is it sponsored, endorsed, validated, or supported by Wazuh, Inc. Its use is at the user’s own risk, and Wazuh, Inc. assumes no responsibility or liability in connection with it.*

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/flow-dark.svg">
  <img src="docs/images/flow-light.svg" alt="Wazuh 4, Sigma and ElastAlert2 rules go in. Wazuh 5 rules, alerting monitors, other formats and a report come out" width="100%">
</picture>
</p>

> [!IMPORTANT]
> This is a release candidate. Converted Windows rules raised live alerts from real agent events on a Wazuh 5.0.0 lab
> server, after a detector was created for them by hand. Keep Wazuh 4 running until you have seen the same on your own server.

## Migrate a whole ruleset

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/migrate-dark.png">
  <img src="docs/images/migrate-light.png" alt="The Migrate page: 34.0% of the stock Wazuh 4 rules convert, with the reasons for the rest and what to change on the server first" width="100%">
</picture>
</p>

Choose a folder, and every rule in it and its subfolders gets one result:

| Result | Meaning |
|---|---|
| **Converts** | Written as a Wazuh 5 rule. |
| **Becomes a monitor** | It counts events, which a Wazuh 5 rule cannot do. Written for the alerting plugin. |
| **Not mapped yet** | Wazuh 5 could express it, SigmaForge does not know how yet. Usually a field name you can add. |
| **Not possible** | Wazuh 5.0.0 has nothing for it, such as CDB lists or a source without a decoder. |
| **Already broken** | The rule cannot fire today either. |
| **Never alerts** | Level 0 or `noalert`. Carried into the rules under it, not counted. |
| **Already Wazuh 5** | A Wazuh 5 rule, such as one of Wazuh's own. Shown as it is and scored for ATT&CK coverage, not counted. |

Of the 3,808 stock Wazuh 4 rules that can alert, 1,294 convert (34.0%). Leaving out what Wazuh 5.0.0 cannot express, that
is 60.8%. Add your `alerts.json` to see the share by real alerts, which often says more.

Your own rules and Wazuh's stock rules get separate bars, because Wazuh 5 brings rules of its own. For the same reason the
download holds only your own rules until you choose otherwise; on the command line that is `--own-only`.

Rules that test `rule.mitre.id` on Sysmon events never fire, since that is another rule's result. If your Sysmon
configuration writes `technique_id=...` into RuleName, **Repair them** or `--sysmon-tags` makes the rules test that
instead. Without those tags the repaired rules load and stay silent.

## What your rules cover in ATT&CK

<p align="center">
  <img src="docs/images/coverage.png" alt="The ATT&amp;CK coverage page for Wazuh's stock rules: claimed, detected, observed and telemetry shown as four separate answers above the matrix" width="100%">
</p>

```
python tools/coverage.py out/ --telemetry archives_sample.jsonl -o coverage/ --layer --html
```

**ATT&CK coverage** in the menu opens this for the loaded rules. The command above also writes three ATT&CK Navigator
layers, `gaps.csv`, `techniques.csv` and `coverage.json`; `out/` is what `migrate` wrote. Four answers stay separate: what
rule tags claim, what rule logic detects on any events, what it observes the way ATT&CK's analytics ask, and what your
telemetry allows.

Repeat `--telemetry` to merge samples. An event code in none of them counts as not collected, so a short sample reads low.
`--evidence` takes the rules you have seen fire on real events. It is tied to the exact logic, so editing a rule drops it.

A rule counts for a technique only if it reads the events ATT&CK's analytic names, those events are collected, and it looks
for that behaviour. The last part is checked against ATT&CK's own wording, so it errs low: a rule that claims the technique
and reads the right events but matches nothing ATT&CK describes is listed for a check by hand. Confirm those under
`confirmed` in `config/coverage_scope.yml`. Platforms and gap weights are set there too.

How low it errs was measured on 60 random rule–technique pairs from Wazuh 5.0.0's own ruleset, judged by hand: every
credit given was right, and about half of the rules that clearly detect their technique were credited. Read the number as
a floor. Much of what it misses is caught through events the analytic does not name, such as a PowerShell script block
for process injection: **Detected by rule logic, any events** counts those, when the rule claims the technique and tests a
word ATT&CK uses for it. It is looser: about 9 in 10 of its extra credits were right when checked by hand.

- Only Wazuh 5 rules are counted: converted ones, and ones loaded that already were.
- ATT&CK publishes one analytic per technique and platform. Satisfying it is a baseline, not the end.
- Of the telemetry sample only decoder names, channels and event codes are kept, never log content. The output still names
  your rules, so treat it as internal.
- Log sources are mapped in `config/attack_logsource_map.yml`; put your own in `attack_logsource_map.local.yml`.
- `python tools/attack_sync.py` rebuilds the ATT&CK tables from a pinned release (20.1).

## Manage your rules

<p align="center">
  <img src="docs/images/manage.png" alt="Editing a Wazuh 4 rule: the rule in a text box, and below it the lines that change in its file" width="100%">
</p>

Open a rule in **Explore** to edit, copy, disable or delete it, or to add a rule under it. **Manage** lists what you
changed, the rules you disabled and every file, and adds new rules, also in a new file. A rule Wazuh ships is never changed
in place: **Change a copy** writes one with `overwrite="yes"` into one of your own files.

Nothing changes by mistake:

- **Each change is checked first** against the whole loaded ruleset and shown as the lines that change in the file. The
  button that makes it is off until the check passes, and off again as soon as you type.
- **A change that breaks something is refused**, not warned about: a file that no longer reads, an id used twice, a
  parent that does not exist, a new error from the checks on the Check page, or removing a rule that others depend on.
  To silence such a rule, set its level to 0 instead.
- **Deleting a rule needs its id typed.** A new rule cannot be added while the template's `REPLACE_ME` is still in it.
- **Only one rule changes**, as text: comments, variables and the rest of the file stay as they were. A disabled rule stays
  in its file as a comment, so it can be enabled again.
- **Nothing is written until you save.** Undo and Discard work until then, and loading other rules over unsaved changes
  is refused. Saving backs up each file into `backups/` first, keeps its line endings and encoding, and refuses a file
  that changed on disk since it was read. Files that did not come from a folder on this computer are downloaded instead.
- **SigmaForge does not deploy.** Load the saved files into the manager yourself and restart it.
- **Only on your own computer by default.** Started for others (`--host 0.0.0.0`), it is read-only unless you add
  `--allow-edits`; `--read-only` turns changes off everywhere.

## The other pages

<table>
  <tr>
    <td width="50%" valign="top"><img src="docs/images/convert.png" alt="The Convert page with a Wazuh 4 rule and its Wazuh 5 version"><br><b>Convert</b><br>Paste one rule and get the result, with notes on what to check.</td>
    <td width="50%" valign="top"><img src="docs/images/explore.png" alt="The Explore page showing one rule, with its parent on the left and its children on the right"><br><b>Explore</b><br>See which rule depends on which before you change one. Zoom in and out, or view one rule with its parents and children.</td>
  </tr>
  <tr>
    <td valign="top"><img src="docs/images/check.png" alt="The Check page with a rule that can never fire"><br><b>Check</b><br>Find mistakes that switch a detection off without an error.</td>
    <td valign="top"><img src="docs/images/logtest.png" alt="The Log test page with a failed SSH login"><br><b>Log test</b><br>Try a log line, with Wazuh's own engine when one is reachable.</td>
  </tr>
</table>

## Quick start

Linux and macOS:

```bash
git clone https://github.com/albab-42/sigmaforge.git && cd sigmaforge
make setup && source .venv/bin/activate
sigmaforge serve --open          # http://127.0.0.1:8787
```

Windows PowerShell:

```powershell
git clone https://github.com/albab-42/sigmaforge.git; cd sigmaforge
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
sigmaforge serve --open
```

<details>
<summary>Docker</summary>

```bash
cp .env.example .env && docker compose up -d --build
```

</details>

No ruleset at hand? **Look around with Wazuh's own rules** on the start page loads the 4,486 stock rules that ship with
SigmaForge.

For your own, collect both rule folders from your manager, so parents and exceptions resolve against your version of the stock
rules, and drop the archive on the page:

```bash
sudo tar czf wazuh-rules.tar.gz -C / var/ossec/ruleset/rules var/ossec/etc/rules
```

There is no login. Keep it on your own machine or an internal network. If people open it under a domain name, list that name
in `SIGMAFORGE_ALLOWED_HOSTS`.

## Before you load the result

- **Your rules stay silent until you create a detector for them**, under Ruleset management, Detectors. Wazuh creates none
  for custom rules.
- **Wazuh 5.0.0 refuses a detector with more than 50 rules**, and that integration then raises nothing. The report names
  the integrations over the limit and the setting to raise.
- **It allows 10 alerting monitors** until you raise `plugins.alerting.monitor.max_monitors`.
- **Most integrations ship switched off.** The report lists the ones your rules need.
- **Parents alert too.** Where a parent and its child both match, Wazuh 4 shows one alert and Wazuh 5 shows both.
  `--child-alerts deepest` keeps the Wazuh 4 behaviour.
- **Send one known event through your own Wazuh 5** and look for the finding before you rely on the rules.

## Command line

```bash
sigmaforge migrate wazuh-rules.tar.gz -o out/                          # rules, monitors and REPORT.md
sigmaforge migrate wazuh-rules.tar.gz -o out/ --alerts alerts.json     # also weigh by real alerts
sigmaforge migrate wazuh-rules.tar.gz -o out/ --own-only               # without Wazuh's stock rules
sigmaforge convert local_rules.xml -t wazuh5 -o rules5.yml
sigmaforge convert rule.yml -t wazuh-xml -o local_rules.xml
sigmaforge lint /var/ossec/etc/rules --fail-on error
sigmaforge graph /var/ossec/etc/rules --rule 130500                    # what depends on it
```

`lint --fail-on error`, `convert --fail-on-blocker` and `migrate` (when a file could not be read) exit non-zero, so they
work as checks before a merge.

## Documentation

| Read | For |
|---|---|
| [Manual (PDF)](docs/SigmaForge-Manual.pdf) | Every page and command, with screenshots |
| [SETUP.md](SETUP.md) | Install and a first migration, step by step |
| [Reference](docs/REFERENCE.md) | How conversion works, the checks, field maps, code layout, limits |
| [DEPENDENCIES.md](DEPENDENCIES.md) | What each note the tool prints means |
| [WAZUH5.md](WAZUH5.md) | What was verified about Wazuh 5 itself |
| [HANDOVER.md](HANDOVER.md) | Maintaining the project |

## Licence

Copyright (C) 2026 albab-42. SigmaForge is free software under the [GNU General Public License, version 2](LICENSE), and comes
without any warranty.

It includes material from others: `config/stock_rules.json.gz` holds the rules of Wazuh 4, copyright Wazuh, Inc., under GPL
version 2. The ATT&CK tables in `config/` are © The MITRE Corporation, reproduced under the
[ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

SigmaForge is an independent project and is not affiliated with Wazuh, SigmaHQ or MITRE.
