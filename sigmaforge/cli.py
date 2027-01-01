"""SigmaForge command line.

Everything the web UI does is available here so the same checks can run in a
pipeline. `lint` exits non-zero on errors, which is the piece you want in a
pre-merge hook for local_rules.xml.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sys
import textwrap
import threading
import webbrowser
from typing import List, Optional

import yaml

from . import __version__, yamlio
from .service import Converter, Workspace, default_home, has_config, load_settings

BOLD, DIM, RED, YELLOW, CYAN, GREEN, RESET = (
    "\033[1m", "\033[2m", "\033[31m", "\033[33m", "\033[36m", "\033[32m", "\033[0m"
)
SEVERITY_COLOR = {"error": RED, "warning": YELLOW, "info": CYAN}

# Set by main() from --color. "auto" resolves per stream.
COLOR_MODE = "auto"


def _enable_windows_ansi() -> bool:
    """Turn on ANSI escape handling in a Windows console.

    Windows Terminal does this itself; the classic conhost that
    `Administrator: Windows PowerShell` opens does not, and prints the escape
    codes literally as `<-[33m`. Windows 10 1511 and later can switch it on
    per handle, so ask, and report whether it worked.
    """
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ok = True
        for handle_id in (-11, -12):  # stdout, stderr
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_ulong()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                continue  # redirected to a file or a pipe; nothing to enable
            ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            if not kernel32.SetConsoleMode(
                handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
            ):
                ok = False
        return ok
    except Exception:
        return False


def _no_color(stream=None) -> bool:
    if COLOR_MODE == "never":
        return True
    if COLOR_MODE == "always":
        return False
    if os.environ.get("NO_COLOR"):
        return True
    if os.environ.get("TERM", "") == "dumb":
        return True
    stream = stream or sys.stdout
    try:
        if not stream.isatty():
            return True
    except (AttributeError, ValueError):
        return True
    # A Windows console that will not accept ANSI prints the raw escapes,
    # which is far worse than plain text. Only colour if it accepted them.
    if os.name == "nt" and not _WINDOWS_ANSI_OK:
        return True
    return False


_WINDOWS_ANSI_OK = _enable_windows_ansi()


def paint(text: str, color: str, stream=None) -> str:
    return text if _no_color(stream) else f"{color}{text}{RESET}"


def term_width(default: int = 100) -> int:
    try:
        width = shutil.get_terminal_size((default, 24)).columns
    except Exception:
        width = default
    return max(60, min(width, 120))


def wrap(text: str, indent: str = "", width: Optional[int] = None) -> str:
    """Wrap to the console width with a hanging indent.

    Unwrapped, a 300-character `check:` line breaks at whatever column the
    console happens to end at and the notes become unreadable -- which is most
    of why the raw output looked like noise.
    """
    limit = (width or term_width()) - len(indent)
    lines = textwrap.wrap(text, width=max(30, limit)) or [""]
    return "\n".join(indent + line for line in lines)


def utf8_output() -> None:
    """Rules hold any language. A redirected stream on Windows uses the old code page and stops at the first
    character that is not in it."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and not stream.isatty():
            stream.reconfigure(encoding="utf-8")


def default_base_dir() -> str:
    """Where config/ is: $SIGMAFORGE_HOME, the current folder, or the installation itself."""
    return "." if not os.environ.get("SIGMAFORGE_HOME") and has_config(".") else default_home()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sigmaforge", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"SigmaForge {__version__}")
    parser.add_argument("--settings", default=None, help="path to settings.yml")
    parser.add_argument("--base-dir", default=default_base_dir(), help="the folder that holds config/")
    parser.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                        help="colour output. 'auto' turns it off when the console cannot "
                             "render ANSI, which is the default on classic Windows PowerShell")
    sub = parser.add_subparsers(dest="command", required=True)

    convert = sub.add_parser("convert", help="convert rules between formats")
    convert.add_argument("input", help="file to read, or - for stdin")
    convert.add_argument("-f", "--from", dest="source", default="auto",
                         choices=["auto", "sigma", "wazuh-xml", "wazuh5-yaml", "elastalert2"])
    convert.add_argument("-t", "--to", dest="target", required=True,
                         choices=["sigma", "wazuh-xml", "wazuh5", "wazuh5-yaml", "elastalert2"])
    convert.add_argument("-o", "--output", default="-")
    convert.add_argument("--start-id", type=int, default=None, help="first rule id to allocate")
    convert.add_argument("--strict", action="store_true", help="exit non-zero if any warning is raised")
    convert.add_argument("--no-deps", action="store_true",
                         help="do not print the Dependencies section")
    convert.add_argument("--deps-out", default=None, metavar="FILE",
                         help="also write the Dependencies section to a markdown file")
    convert.add_argument("--deps-json", action="store_true",
                         help="print the Dependencies section as JSON instead of text")
    convert.add_argument("--context", nargs="*", default=[], metavar="PATH",
                         help="rules to resolve if_sid/if_group against, without converting them (e.g. /var/ossec/ruleset/rules). Directories are walked.")
    convert.add_argument("--no-fold-parents", action="store_true",
                         help="do not fold Wazuh parent-rule conditions into flat output formats")
    convert.add_argument("--fail-on-blocker", action="store_true",
                         help="exit non-zero if any dependency is a blocker")

    deps = sub.add_parser("deps", help="show only the Dependencies section for a conversion")
    deps.add_argument("input", help="file to read, or - for stdin")
    deps.add_argument("-f", "--from", dest="source", default="auto",
                      choices=["auto", "sigma", "wazuh-xml", "wazuh5-yaml", "elastalert2"])
    deps.add_argument("-t", "--to", dest="target", required=True,
                      choices=["sigma", "wazuh-xml", "wazuh5", "wazuh5-yaml", "elastalert2"])
    deps.add_argument("--context", nargs="*", default=[], metavar="PATH",
                      help="rules to resolve if_sid/if_group against, without converting them (e.g. /var/ossec/ruleset/rules). Directories are walked.")
    deps.add_argument("--json", action="store_true")
    deps.add_argument("--markdown", action="store_true")
    deps.add_argument("-o", "--output", default="-")
    deps.add_argument("--fail-on-blocker", action="store_true")

    mig = sub.add_parser("migrate", help="convert a whole ruleset to Wazuh 5 and report what carries over")
    mig.add_argument("paths", nargs="+", help="rule files, folders, or a .zip/.tar.gz of them")
    mig.add_argument("-o", "--out", default=None, metavar="DIR", help="write the rules and the report here")
    mig.add_argument("--alerts", default=None, metavar="FILE",
                     help="alerts.json or a rule,count CSV: also report coverage by alert volume")
    mig.add_argument("--child-alerts", choices=["both", "deepest"], default="both",
                     help="both: parent and child each alert, as Wazuh 5 does; deepest: silence the parent "
                          "where a converted child matches, as Wazuh 4 does")
    mig.add_argument("--sysmon-tags", action="store_true",
                     help="repair rules that test rule.mitre.id: test the technique in Sysmon's RuleName instead. "
                          "Needs a Sysmon configuration that writes technique_id=... there")
    mig.add_argument("--case", choices=["fold", "literal"], default="fold")
    mig.add_argument("--unbound-match", choices=["message", "quarantine", "block"], default="message")
    mig.add_argument("--own-only", action="store_true",
                     help="write your own rules only. Wazuh 5 brings its own version of the stock rules")
    mig.add_argument("--json", action="store_true", help="print the summary as JSON")

    lint_cmd = sub.add_parser("lint", help="find breakage in a ruleset")
    lint_cmd.add_argument("paths", nargs="+", help="rule files or directories")
    lint_cmd.add_argument("--json", action="store_true")
    lint_cmd.add_argument("--min-severity", default="info", choices=["info", "warning", "error"])
    lint_cmd.add_argument("--fail-on", default="error", choices=["never", "error", "warning", "info"])

    graph_cmd = sub.add_parser("graph", help="print the rule dependency tree")
    graph_cmd.add_argument("paths", nargs="+")
    graph_cmd.add_argument("--json", action="store_true")
    graph_cmd.add_argument("--domain", default=None, help="limit output to one use-case domain")
    graph_cmd.add_argument("--rule", default=None, help="show the blast radius of one rule id")

    test_cmd = sub.add_parser("logtest", help="run a raw log through the analysis engine")
    test_cmd.add_argument("log", help="raw log line, or - for stdin")
    test_cmd.add_argument("--paths", nargs="*", default=[], help="rules to load for offline matching")
    test_cmd.add_argument("--backend", default="auto", choices=["auto", "socket", "api", "offline"])
    test_cmd.add_argument("--log-format", default="syslog")
    test_cmd.add_argument("--location", default="sigmaforge")
    test_cmd.add_argument("--json", action="store_true")

    serve = sub.add_parser("serve", help="start the web interface")
    serve.add_argument("--host", default=os.environ.get("SIGMAFORGE_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("SIGMAFORGE_PORT", "8787")))
    serve.add_argument("--open", action="store_true", help="open the page in your browser")
    serve.add_argument("--reload", action="store_true", help="restart when the source changes, for development")
    edits = serve.add_mutually_exclusive_group()
    edits.add_argument("--read-only", action="store_true", help="never change rules, even on this computer")
    edits.add_argument("--allow-edits", action="store_true",
                       help="let others who reach this port change rules too (off when --host is not this computer)")
    return parser


def _read(path: str) -> str:
    if path == "-":
        raw = getattr(sys.stdin, "buffer", None)
        return yamlio.decode(raw.read()) if raw else sys.stdin.read()
    if os.path.isdir(path):
        raise ValueError(f"{path} is a folder; `sigmaforge migrate {path}` converts a whole folder")
    return yamlio.read_text(path)


SEVERITY_HEADING = {
    "blocker": ("MUST RESOLVE", "deploying as-is means the rule is wrong or dead", RED),
    "attention": ("CONFIRM BEFORE DEPLOY", "likely to bite, check it", YELLOW),
    "info": ("NOTED", "context, no action needed", CYAN),
}

KIND_TAG = {"applied": "changed", "confirm": "verify", "manual": "by hand"}


def print_dependencies(report, stream=sys.stderr, show_rules: bool = True) -> None:
    """The Dependencies section, laid out for a terminal.

    Written to stderr so `sigmaforge convert ... > rules.xml` still produces a
    clean file while the analyst reads the notes on screen.
    """
    if report is None:
        return
    items = report.sorted_items()
    width = term_width()

    def line(text=""):
        print(text, file=stream)

    if not items:
        line(paint("Dependencies: nothing to flag for this conversion.", GREEN, stream))
        return

    counts = report.counts
    line()
    line(paint("=" * width, DIM, stream))
    line(paint(f" DEPENDENCIES   {report.source_format} -> {report.target_format}", BOLD, stream))
    summary = (f" {counts['blocker']} to resolve   "
               f"{counts['attention']} to confirm   {counts['info']} noted")
    line(paint(summary, DIM, stream))
    line(paint("=" * width, DIM, stream))

    for severity in ("blocker", "attention", "info"):
        group = [i for i in items if i.severity == severity]
        if not group:
            continue
        heading, hint, colour = SEVERITY_HEADING[severity]
        line()
        line(paint(f"{heading}  ({len(group)})", colour, stream) + paint(f"  {hint}", DIM, stream))
        line(paint("-" * width, DIM, stream))
        for item in group:
            line()
            tag = paint(f"  [{item.code}]", colour, stream)
            line(f"{tag} {paint(KIND_TAG.get(item.kind, item.kind), DIM, stream)}")
            line(wrap(item.note, indent="    ", width=width))
            if item.detail:
                line(paint(wrap("check: " + item.detail, indent="    ", width=width), DIM, stream))
            if show_rules and item.rules:
                shown = ", ".join(item.rules[:10])
                more = f"  (+{len(item.rules) - 10} more)" if len(item.rules) > 10 else ""
                line(paint(wrap(f"rules: {shown}{more}", indent="    ", width=width), DIM, stream))
    line()


def cmd_deps(args, converter: Converter) -> int:
    text = _read(args.input)
    name = "" if args.input == "-" else os.path.basename(args.input)
    result = converter.convert(text, args.source, args.target, name,
                               scope=load_context(args.context, converter))
    for error in result.errors:
        print(paint(f"error  {error}", RED), file=sys.stderr)
    if not result.ok:
        return 1
    report = result.dependencies
    if args.json:
        rendered = json.dumps(report.to_dict(), indent=2)
    elif args.markdown or args.output != "-":
        rendered = report.render_markdown()
    else:
        print_dependencies(report, stream=sys.stdout)
        return 1 if (args.fail_on_blocker and report.blockers) else 0
    if args.output == "-":
        print(rendered)
    else:
        with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
        print(paint(f"wrote {args.output}", GREEN), file=sys.stderr)
    return 1 if (args.fail_on_blocker and report.blockers) else 0


def load_context(paths, converter: Converter):
    """Load rules used only to resolve parent references.

    This is the same thing the Explore view does; the CLI needs it too so a
    pipeline can resolve stock parents without concatenating rule files.
    """
    if not paths:
        return None
    scope = Workspace(converter)
    scope.load_paths(list(paths))
    for error in scope.errors:
        print(paint(f"context  {error}", YELLOW), file=sys.stderr)
    if scope.rules:
        print(paint(f"context: {len(scope.rules)} rules loaded for parent resolution", DIM),
              file=sys.stderr)
    return scope.rules or None


def cmd_convert(args, converter: Converter) -> int:
    text = _read(args.input)
    name = "" if args.input == "-" else os.path.basename(args.input)
    result = converter.convert(
        text, args.source, args.target, name, args.start_id,
        fold_parents=not args.no_fold_parents,
        scope=load_context(args.context, converter),
    )

    for error in result.errors:
        print(paint(f"error  {error}", RED), file=sys.stderr)
    for warning in result.warnings:
        print(paint(f"warn   {warning}", YELLOW), file=sys.stderr)
    if not result.ok:
        return 1

    if args.output == "-":
        sys.stdout.write(result.output)
        for monitor in result.monitors:
            sys.stdout.write(f"{'---' if result.output else ''}\n# Monitor for rule {monitor['id']}: "
                             f"POST /_plugins/_alerting/monitors\n{monitor['text']}".lstrip("\n"))
    else:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(result.output)
        for monitor in result.monitors:
            path = f"{os.path.splitext(args.output)[0]}.monitor-{monitor['id']}.json"
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(monitor["text"])
            print(paint(f"wrote {path}: create it with POST /_plugins/_alerting/monitors", GREEN), file=sys.stderr)
        stats = result.stats
        print(paint(
            f"wrote {args.output}: {stats['rules_in']} in -> {stats['rules_out']} out "
            f"({stats['source_format']} -> {stats['target_format']})", GREEN), file=sys.stderr)
    if result.stats.get("unmapped_fields"):
        print(paint("unmapped fields: " + ", ".join(result.stats["unmapped_fields"]), YELLOW), file=sys.stderr)

    report = result.dependencies
    if report is not None and args.deps_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.deps_out)), exist_ok=True)
        with open(args.deps_out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(report.render_markdown())
        print(paint(f"wrote {args.deps_out}", GREEN), file=sys.stderr)
    if report is not None and not args.no_deps:
        if args.deps_json:
            print(json.dumps(report.to_dict(), indent=2), file=sys.stderr)
        else:
            print_dependencies(report)

    if args.fail_on_blocker and report is not None and report.blockers:
        return 1
    return 1 if (args.strict and result.warnings) else 0


def load_errors(workspace: Workspace) -> bool:
    """Say which files could not be read. A check that skipped a file must not look like a clean one."""
    for error in workspace.errors:
        print(paint(f"load error  {error}", RED), file=sys.stderr)
    return bool(workspace.errors)


def cmd_lint(args, converter: Converter) -> int:
    workspace = Workspace(converter)
    workspace.load_paths(args.paths)
    unread = load_errors(workspace)
    report = workspace.lint()
    ranks = {"info": 0, "warning": 1, "error": 2}
    minimum = ranks[args.min_severity]
    findings = [f for f in report.findings if ranks[f.severity] >= minimum]

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        by_source = {}
        for finding in findings:
            by_source.setdefault(finding.source or "(input)", []).append(finding)
        for source, group in sorted(by_source.items()):
            print(f"\n{paint(source, BOLD)}")
            for finding in sorted(group, key=lambda f: -ranks[f.severity]):
                location = f":{finding.line}" if finding.line else ""
                head = f"  {paint(finding.severity.upper().ljust(7), SEVERITY_COLOR[finding.severity])}"
                rule = f"rule {finding.rule_id}{location}" if finding.rule_id else "(ruleset)"
                print(f"{head} {finding.code}  {paint(rule, DIM)}  {finding.message}")
                for line in (finding.detail or "").splitlines():
                    print(f"          {paint(line, DIM)}")
                if finding.fix:
                    print(f"          {paint('fix: ' + finding.fix, CYAN)}")
        summary = report.to_dict()["summary"]
        print(f"\n{summary['checked']} rules checked  "
              f"{paint(str(summary['errors']) + ' errors', RED)}  "
              f"{paint(str(summary['warnings']) + ' warnings', YELLOW)}  "
              f"{paint(str(summary['info']) + ' info', CYAN)}")

    if unread and (args.fail_on != "never" or not workspace.rules):
        return 1
    if args.fail_on == "never":
        return 0
    threshold = ranks[args.fail_on]
    return 1 if any(ranks[f.severity] >= threshold for f in report.findings) else 0


def cmd_graph(args, converter: Converter) -> int:
    workspace = Workspace(converter)
    workspace.load_paths(args.paths)
    if load_errors(workspace) and not workspace.rules:
        return 1
    graph = workspace.graph()
    nodes = {n.id: n for n in graph.nodes}

    if args.rule:
        if args.rule not in nodes:
            print(paint(f"rule {args.rule} is not in these rules", RED), file=sys.stderr)
            return 1
        downstream = workspace.blast_radius(args.rule)
        if args.json:
            print(json.dumps({"rule": args.rule, "descendants": downstream}, indent=2))
        else:
            print(f"{paint(args.rule, BOLD)} has {len(downstream)} downstream rule(s):")
            for rule_id in downstream:
                node = nodes.get(rule_id)
                print(f"  {rule_id}  L{node.level if node else '?'}  {node.label if node else ''}")
        return 0

    if args.json:
        print(json.dumps(graph.to_dict(), indent=2))
        return 0

    children = {}
    parents = {}
    for edge in graph.edges:
        children.setdefault(edge.source, []).append(edge)
        parents.setdefault(edge.target, []).append(edge.source)

    def line(node, kind, prefix, connector, repeat):
        badge = paint(f"L{node.level}".ljust(4), RED if node.level >= 12 else YELLOW if node.level >= 7 else DIM)
        tag = "" if kind in (None, "parent") else paint(f"[{kind}] ", DIM)
        note = paint("  (shown above)", DIM) if repeat else (paint("  [freq]", CYAN) if node.has_correlation else "")
        label = paint(node.label, DIM) if node.external else node.label
        return f"{prefix}{connector}{tag}{paint(node.id.ljust(8), BOLD)} {badge} {label}{note}"

    def render(node_id, kind, prefix, connector, drawn, path):
        node = nodes.get(node_id)
        if node is None:
            return
        repeat = node_id in drawn
        print(line(node, kind, prefix, connector, repeat))
        if repeat or node_id in path:
            return
        drawn.add(node_id)
        kids = sorted(children.get(node_id, []), key=lambda e: e.target)
        for index, edge in enumerate(kids):
            last = index == len(kids) - 1
            render(edge.target, edge.kind, prefix + ("   " if not connector else ("   " if last else "|  ")),
                   "`- " if last else "|- ", drawn, path | {node_id})

    for domain, members in graph.domains.items():
        if args.domain and args.domain.lower() not in domain.lower():
            continue
        member_set = set(members)
        entries = [m for m in members if not any(p in member_set for p in parents.get(m, []))]
        if not entries:
            continue
        print(f"\n{paint(domain, BOLD)}  ({len(members)} rules)")
        drawn = set()
        for entry in sorted(entries):
            render(entry, None, "  ", "", drawn, frozenset())

    stats = graph.to_dict()["stats"]
    print(f"\n{stats['rules']} rules  {stats['edges']} edges  "
          f"{paint(str(stats['dangling']) + ' references outside the loaded set', YELLOW if stats['dangling'] else DIM)}")
    return 0


def cmd_logtest(args, converter: Converter) -> int:
    from .logtest import LogtestRunner

    log = sys.stdin.read().strip() if args.log == "-" else args.log
    rules: List = []
    if args.paths:
        workspace = Workspace(converter)
        workspace.load_paths(args.paths)
        if load_errors(workspace) and not workspace.rules:
            return 1
        rules = workspace.rules

    runner = LogtestRunner(converter.settings.get("logtest", {}))
    result = runner.run(log, args.log_format, args.location, args.backend, rules)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.ok else 1

    if not result.ok:
        print(paint(f"logtest failed ({result.backend}): {result.error}", RED))
        return 1
    print(f"backend  {result.backend}{paint('  (approximate)', YELLOW) if result.approximate else ''}")
    if result.decoder:
        print(f"decoder  {paint(result.decoder, GREEN)}")
    elif not result.approximate:
        print(f"decoder  {paint('none matched', RED)}")
    if result.fields:
        print("fields")
        for key, value in sorted(result.fields.items()):
            print(f"  {key} = {value}")
    if result.rule_id:
        print(f"rule     {paint(result.rule_id, BOLD)}  level {result.rule_level}  {result.rule_description}")
    elif not result.candidates:
        print(paint("rule     no rule matched", YELLOW))
    for candidate in result.candidates[:10]:
        mark = paint("full", GREEN) if candidate["complete"] else paint(
            f"{candidate['matched']}/{candidate['total']}", YELLOW)
        print(f"  {mark}  {candidate['rule_id']}  L{candidate['level']}  {candidate['description']}")
        for miss in candidate["unmatched"][:3]:
            print(f"        {paint('unmatched: ' + miss['field'] + ' ' + miss['operator'] + ' ' + ','.join(miss['values'])[:60], DIM)}")
    for message in result.messages:
        print(paint(f"note     {message}", DIM))
    return 0


def cmd_migrate(args, converter: Converter) -> int:
    from . import migrate
    workspace = Workspace(converter)
    for path in args.paths:
        workspace.load_paths([path], replace=False)
    for error in workspace.errors:
        print(paint(f"error  {error}", RED), file=sys.stderr)
    if not workspace.rules:
        print(paint("no rules found", RED), file=sys.stderr)
        return 1
    done = migrate.run(converter, workspace.rules, workspace.sigma, workspace.errors, case=args.case,
                       unbound_match=args.unbound_match, child_alerts=args.child_alerts, sysmon_tags=args.sysmon_tags)
    weighed = None
    if args.alerts:
        opener = gzip.open if args.alerts.endswith(".gz") else open
        with opener(args.alerts, "rt", encoding="utf-8-sig", errors="replace") as handle:
            weighed = done.weigh(migrate.count_alerts(handle))
        if not weighed["total"]:
            print(paint(f"error  {args.alerts}: no alerts found. Use alerts.json, one alert per line, or a CSV of rule,count",
                        RED), file=sys.stderr)
            return 1
    s = done.summary()
    stale = done.write(args.out, weighed, args.own_only) if args.out else []
    if args.json:
        print(json.dumps({**s, "alerts": weighed} if weighed else s, indent=2))
    else:
        c = s["counts"]
        print(f"{c['converted']} of {s['can_alert']} rules that can alert convert ({s['share']}%)")
        print(f"  {c['monitor']:>6}  counting rules, written as alerting monitors\n  {c['todo']:>6}  not mapped yet\n  {c['gap']:>6}  Wazuh {s['target']} cannot express\n"
              f"  {c['defect']:>6}  already broken\n  {s['silent']:>6}  never alert in Wazuh 4 (not counted)")
        for name, k in (("your own rules", s["own"]), ("Wazuh's stock rules", s["stock"])):
            if sum(s["own"].values()) and sum(s["stock"].values()):
                print(f"  {k['converted'] + k['monitor']} of {sum(k.values())} of {name} carry over, monitors included")
        if s["repairable"] and not args.sysmon_tags:
            print(paint(f"{s['repairable']} rules test rule.mitre.id and can be repaired with --sysmon-tags", YELLOW))
        if weighed and weighed["total"]:
            print(f"{weighed['converted']:,} of {weighed['total']:,} alerts "
                  f"({100 * weighed['converted'] / weighed['total']:.1f}%) come from rules that convert; "
                  f"{weighed['rules_carried']} of the {weighed['rules']} rules that raised them carry over")
        load = s["load"]["own" if args.own_only else "all"]
        for e in load["enable"]:
            print(paint(f"enable the {e['integration']} integration first ({e['rules']} rules)", YELLOW))
        if args.out:
            extra = f" {load['monitors']} monitors," if load["monitors"] else ""
            print(paint(f"wrote {args.out}: {load['rules']} rules,{extra} REPORT.md, coverage.csv", GREEN))
            if sum(s["own"].values()) and sum(s["stock"].values()) and not args.own_only:
                print("Wazuh 5 brings its own version of the stock rules; --own-only writes just yours")
    if stale:
        print(paint(f"{len(stale)} files in {args.out} are from an earlier run and not part of this result. Delete them "
                    f"before you load the folder: {', '.join(stale[:5])}{' ...' if len(stale) > 5 else ''}", YELLOW), file=sys.stderr)
    return 1 if workspace.errors else 0


def cmd_serve(args, converter: Converter) -> int:
    import uvicorn

    os.environ.setdefault("SIGMAFORGE_HOME", os.path.abspath(args.base_dir))
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}"
    print(paint(f"SigmaForge {__version__} on {url}", GREEN))
    local = args.host in ("127.0.0.1", "localhost", "::1")
    edits = not args.read_only and (local or args.allow_edits)
    os.environ["SIGMAFORGE_EDITS"] = "on" if edits else "off"
    if not local:
        print(paint("Anyone who can reach this port can use it: there is no login.", YELLOW))
        print(paint("They can change rules too." if edits else
                    "Rules cannot be changed from it. Start it with --allow-edits to let them.", YELLOW))
    elif not edits:
        print("Read-only: rules cannot be changed.")
    if args.open:
        threading.Timer(1.5, webbrowser.open, [url]).start()
    uvicorn.run("sigmaforge.api:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    global COLOR_MODE
    COLOR_MODE = args.color
    utf8_output()
    if args.settings and not os.path.isfile(args.settings):
        parser.error(f"--settings {args.settings}: not found")
    if not has_config(args.base_dir):
        parser.error(f"{os.path.abspath(args.base_dir)} has no SigmaForge config folder; check --base-dir and SIGMAFORGE_HOME")
    handlers = {
        "convert": cmd_convert,
        "deps": cmd_deps,
        "lint": cmd_lint,
        "graph": cmd_graph,
        "logtest": cmd_logtest,
        "migrate": cmd_migrate,
        "serve": cmd_serve,
    }
    try:
        converter = Converter(load_settings(args.settings or os.path.join(args.base_dir, "config/settings.yml")),
                              base_dir=args.base_dir)
        return handlers[args.command](args, converter)
    except BrokenPipeError:                     # `sigmaforge graph ... | head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    except KeyboardInterrupt:
        return 130
    except OSError as error:
        what = "not found" if isinstance(error, FileNotFoundError) else error.strerror or str(error)
        print(paint(f"error  {error.filename or ''}: {what}", RED), file=sys.stderr)
    except (ValueError, yaml.YAMLError) as error:
        print(paint(f"error  {error}", RED), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
