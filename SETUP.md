# Setting up SigmaForge

Written for an L2 analyst who has just been handed this folder and has not
seen it before. No prior knowledge of the codebase is assumed. Work top to
bottom; every command is meant to be copied as written.

If you only want to *use* a SigmaForge someone else is already running, skip
to [Using a shared instance](#using-a-shared-instance) at the bottom.

---

## Before you start

You need one of these two things. Pick whichever your machine already has —
there is no advantage to installing the other.

| Route | You need | Best for |
|---|---|---|
| **A. Docker** | Docker Desktop or Docker Engine with Compose | Laptops, shared staging boxes, anywhere you would rather not install Python packages |
| **B. Python** | Python 3.10 or newer | The Wazuh manager itself, or a VM where you want to run the CLI in a pipeline |

Check what you have:

```bash
docker --version          # route A: any recent version is fine
python3 --version         # route B: needs 3.10+
```

You do **not** need internet access at runtime. The web interface has no CDN
links, no webfonts and no external calls, because a SOC network usually will
not allow them. You do need network access once, during install, to fetch the
Python packages — unless you use the offline method described at the end.

---

## Route A: Docker

This is the shortest path and the one to use for anything shared.

**1. Open a terminal in the project folder.** The folder that contains
`docker-compose.yml`. On Windows use PowerShell; the commands are identical.

```bash
cd sigmaforge
```

**2. Copy the environment file.**

```bash
cp .env.example .env
```

Open `.env` in any text editor. You can leave everything as-is for a first
run. The one setting worth knowing about now:

```
SIGMAFORGE_PORT=8787          # change if 8787 is already taken on your machine
```

**3. Build and start it.**

```bash
docker compose up -d --build
```

The first build takes a minute or two. Later starts are instant.

> If your Docker is older, the command is `docker-compose` with a hyphen.

**4. Open it.** Go to <http://localhost:8787> in a browser. You should see
six items down the left side: Migrate, Convert, Explore, Check, Log test and
ATT&CK coverage.

**5. Confirm it is actually working.** On the Convert page, click **Use a
sample**. You should get a Wazuh 5 rule on the right and notes underneath. If you see that, you are done.

**Stopping and starting:**

```bash
docker compose stop           # stop, keep everything
docker compose start          # start again
docker compose down           # stop and remove the container
docker compose logs -f        # watch the log, useful if it will not start
```

**To pick up a change to a config file**, restart — config is read at startup:

```bash
docker compose restart
```

---

## Route B: Python

Use this on the manager itself, or when you want the `sigmaforge` command
available in a shell script or CI job.

**1. Open a terminal in the project folder.**

```bash
cd sigmaforge
```

**2. Create a virtual environment.** This keeps SigmaForge's packages out of
your system Python, which matters on a Wazuh manager where you do not want to
disturb anything.

```bash
python3 -m venv .venv
```

On Debian and Ubuntu this needs `sudo apt install python3-venv` first.

**3. Activate it.** This step is per-terminal — you repeat it every time you
open a new shell.

```bash
source .venv/bin/activate                  # Linux, macOS
.venv\Scripts\activate                     # Windows PowerShell
```

Your prompt should now start with `(.venv)`. If it does not, the activate
step did not work and everything after this will install to the wrong place.

**4. Install.**

```bash
pip install -r requirements.txt
pip install -e .
```

The second line puts a `sigmaforge` command on your PATH inside the venv.

**5. Confirm it works.**

```bash
sigmaforge --help
sigmaforge convert tests/samples/sigma_sshd_bruteforce.yml -t wazuh-xml
```

The second command prints Wazuh XML to your screen and the Dependencies
section below it. If both appear, you are set up.

**6. Start the web interface** (optional — the CLI does everything the UI
does):

```bash
sigmaforge serve
```

Then open <http://127.0.0.1:8787>. Stop it with `Ctrl+C`.

By default it binds to `127.0.0.1`, meaning only your own machine can reach
it. To let colleagues connect, see [Sharing it](#sharing-it-with-the-team).

**Every time you come back to it**, from a fresh terminal:

```bash
cd sigmaforge
source .venv/bin/activate
sigmaforge serve
```

---

## Your first migration to Wazuh 5

**1. Collect the rules from the manager.** Both folders, so that parents and
exceptions resolve against your own version of the stock rules.

```bash
sudo tar czf wazuh-rules.tar.gz -C / var/ossec/ruleset/rules var/ossec/etc/rules
```

**2. Drop the archive on the Migrate page**, or a folder: it is read with all
its subfolders. A few seconds later you see how
much carries over, and why the rest does not. Click a bar or a reason to list
its rules, and a rule to see both versions.

**3. Add alerts.json** under "By alert volume". It is read in your browser and
not uploaded. This tells you whether the rules that fire every day carry over,
which matters more than the plain count.

**4. Read "Before you load them".** It lists the integrations to enable, the
limits to raise and the rules to review. Do these first: a rule that loads into
a disabled integration never fires, and nothing warns you.

**5. Download the rules**, load a few into a Wazuh 5 test space, send a known
event and look for the finding. Then load the rest.

The same from a terminal:

```bash
sigmaforge migrate wazuh-rules.tar.gz -o out/ --alerts alerts.json
```

`out/REPORT.md` is written to be passed on.

---

## Converting to Sigma


**1. Get a copy of the rules.** Never work against the live files.

```bash
mkdir -p ~/rules
cp /var/ossec/etc/rules/local_rules.xml ~/rules/
```

**2. Convert to Sigma, and save the notes alongside it.**

```bash
sigmaforge convert ~/rules/local_rules.xml -t sigma \
  -o ~/rules/local_rules.sigma.yml \
  --deps-out ~/rules/local_rules.dependencies.md
```

You now have two files: the converted rules, and a markdown file listing
everything you have to check. Read the second one before you trust the first.
It is not boilerplate — it is specific to the rules you just converted.

**3. Deal with the parent problem.** The conversion will almost certainly tell
you this:

```
[PARENT-UNRESOLVED] a rule depends on a parent that was not in the converted
input (usually a stock Wazuh rule), so its conditions could not be folded in
and the converted rule is broader than the original
```

A Wazuh rule that says `if_sid 60122` only ever runs on events rule 60122
already matched. The XML does not show you 60122's conditions, so a naive
conversion produces a Sigma rule that matches far more than the original did.

**The stock ruleset ships with SigmaForge**, so most parents resolve with no
setup at all -- 4,486 rules, indexed. You only need the step below when a rule
points at a parent that is not stock, or when your manager has stock rules you
have modified and you want your versions to win:

```bash
sigmaforge convert ~/rules/local_rules.xml -t sigma \
  --context /var/ossec/ruleset/rules \
  -o ~/rules/converted.yml --deps-out ~/rules/converted.md
```

`--context` loads those rules for lookup only — they are not converted and do
not appear in the output. Far fewer unresolved parents, and the rules that
come out actually mean what the Wazuh rules meant.

**In the web interface this is automatic.** Load your rules once, and every
conversion after that resolves against them. The line under the Convert title
says what is loaded.

**4. Going the other way**, Sigma to Wazuh:

```bash
sigmaforge convert some_sigma_rule.yml -t wazuh-xml --start-id 130900
```

`--start-id` decides where new rule ids begin. Pick a number in our local
range that nothing is using.

**5. Before anything is deployed**, check it against what is already there:

```bash
sigmaforge lint ~/rules/ --fail-on error
```

Exit code 0 means clean. Non-zero means do not deploy yet.

---

## Where the settings live

You will not need to touch these to get started, but this is what is where.

| File | What it controls |
|---|---|
| `config/settings.yml` | Rule id range, output group name, logtest socket path, whether parents are folded |
| `config/fieldmaps/*.yml` | Field name translation between Sigma, Wazuh decoders and ECS. **This is the file you will edit most.** One file per log source |
| `config/domains.yml` | The use-case domains rules are grouped into in the Explore view |
| `config/w5_fieldmap.yml` | Field names in Wazuh 5. Add a line here when Migrate says a field is not mapped |
| `config/w5_rule_overrides.local.yml` | Your own decisions about single rules. Create it when you need it |
| `.env` | Port and host for the server |

When a conversion says a field is unmapped, `config/fieldmaps/` is where you
fix it. Add the field under the right log source, restart, convert again. No
Python involved.

---

## Sharing it with the team

By default the server only listens to your own machine. To put it on a
staging box the team can reach:

**Docker:** the compose file publishes the port on this machine only. Change
the line under `ports:` in `docker-compose.yml` to `"8787:8787"`, and colleagues use
`http://<the box's IP>:8787`.

**Python:**

```bash
sigmaforge serve --host 0.0.0.0 --port 8787
```

Started like this it is read-only: anyone who reaches it could otherwise change the loaded rules, and there is no login.
Add `--allow-edits` to let the team change rules through it, and `--read-only` to turn changes off on your own machine
too. The Docker image starts read-only for the same reason.

To keep it running after you close the terminal, use a systemd unit:

```ini
# /etc/systemd/system/sigmaforge.service
[Unit]
Description=SigmaForge
After=network.target

[Service]
Type=simple
User=sigmaforge
WorkingDirectory=/opt/sigmaforge
ExecStart=/opt/sigmaforge/.venv/bin/sigmaforge serve --host 0.0.0.0 --port 8787
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sigmaforge
sudo systemctl status sigmaforge
```

SigmaForge answers to addresses, `localhost` and names without a dot. If
people open it under a full domain name, such as `sigmaforge.example.org`, list
that name in `SIGMAFORGE_ALLOWED_HOSTS`. Otherwise a web page elsewhere could
reach it through a colleague's browser.

There is no authentication in front of it, and everyone shares one loaded
ruleset. It reads rule files and talks to
the manager's logtest socket, so keep it on an internal network and behind
whatever the SOC already uses for internal tools. Do not expose it publicly.

---

## Connecting live log test

The Log test view can use the manager's real analysis engine, which is the
only way to answer "is the decoder even extracting this field". Three
backends, tried in this order:

1. **Manager socket** — only works when SigmaForge runs *on* the manager. It
   needs read access to `/var/ossec/queue/sockets/logtest`, usually by adding
   your user to the `wazuh` group:
   ```bash
   sudo usermod -aG wazuh $USER      # log out and back in for this to apply
   ```
2. **Wazuh API** — works from anywhere. Put credentials in `.env`:
   ```
   WAZUH_API_URL=https://wazuh-manager:55000
   WAZUH_API_USER=sigmaforge
   WAZUH_API_PASSWORD=...
   ```
   Use a read-only API account, not the admin one.
3. **Offline** — always available, needs nothing. It pattern-matches against
   the loaded rules and tells you which rules *could* match. It is labelled
   approximate everywhere in the interface because it cannot tell you anything
   about decoders. Treat it as a hint, never as proof.

Check which one you have:

```bash
curl -s localhost:8787/api/logtest/status
```

---

## When something goes wrong

**`command not found: sigmaforge`** — the virtual environment is not active.
Run `source .venv/bin/activate` and try again.

**`externally-managed-environment` from pip** — you skipped the venv. Go back
to step 2 of Route B. (If you genuinely need a system-wide install on a lab
box, `pip install --break-system-packages -r requirements.txt` works, but do
not do this on the manager.)

**Output is full of `<-[33m` and `<-[0m` on Windows PowerShell** — the classic
console that "Windows PowerShell" opens does not enable ANSI colour handling
by default, so it prints the escape codes literally. SigmaForge now switches
it on at startup, and falls back to plain text if the console refuses. If you
still see them, force it off:

```powershell
sigmaforge --color never convert rules.xml -t sigma
$env:NO_COLOR = 1            # or set it for the whole session
```

Windows Terminal (the newer app, also available from the Start menu) handles
colour correctly and is worth using instead — the output is much easier to
read with severity colouring.

**"SigmaForge does not answer to this name"** — you opened it under a domain
name it does not know. Use the address, or set `SIGMAFORGE_ALLOWED_HOSTS`.

**Port 8787 already in use** — change it: `sigmaforge serve --port 8888`, or
edit `SIGMAFORGE_PORT` in `.env` for Docker.

**Web page loads but nothing happens when you click Convert** — open the
browser console (F12). The API is on the same origin, so this is almost
always the server having stopped. Check `docker compose logs -f` or the
terminal you started it in.

**"no `<rule>` elements found"** — the XML is a fragment without a `<group>`
wrapper, or it is not actually a rule file. SigmaForge wraps fragments
automatically, so if you see this the file is likely a decoder or a config.

**Log test says "offline (approximate)" and you expected live** — either the
socket is not readable (check the group membership above) or the API
credentials are missing. `/api/logtest/status` tells you which.

**Conversion output looks too broad** — read the Dependencies section. This is
almost always `PARENT-UNRESOLVED`; see step 3 above.

---

## Installing with no internet access

If the target machine cannot reach PyPI, build a bundle on a machine that
can, and carry it across:

```bash
# on a machine with internet, same OS and Python version
pip download -r requirements.txt setuptools -d wheels/
tar czf sigmaforge-offline.tar.gz sigmaforge/ wheels/
```

```bash
# on the isolated machine
tar xzf sigmaforge-offline.tar.gz
cd sigmaforge
python3 -m venv .venv && source .venv/bin/activate
pip install --no-index --find-links ../wheels -r requirements.txt
pip install --no-index --find-links ../wheels -e .
```

For Docker, `docker save sigmaforge:4.0.0rc11 | gzip > sigmaforge-image.tar.gz`
on the connected machine and `docker load < sigmaforge-image.tar.gz` on the
isolated one.

---

## Using a shared instance

If someone has already set this up on a staging box, you do not need to
install anything. Open the URL they give you and use the pages:

- **Migrate** — what a ruleset keeps and loses on Wazuh 5.
- **Convert** — paste a rule or drop a file, pick the formats, read the
  Dependencies section underneath the output.
- **Explore** — the parent/child tree, grouped by use case. Zoom with the buttons or Ctrl and the
  mouse wheel, and drag to move. **View rule tree** shows one rule with its parents on the left and
  its children on the right. Click a rule to see
  everything that depends on it.
- **Check** — the linter, over a whole ruleset.
- **Log test** — a raw log against the rules, to see what fires.

You still want the CLI for anything that runs unattended — a pre-merge check
on the rules repository, or a batch conversion. That needs Route B.
