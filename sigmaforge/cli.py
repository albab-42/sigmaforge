"""SigmaForge command line.

Everything the web UI does is available here so the same checks can run in a
pipeline. `lint` exits non-zero on errors, which is the piece you want in a
pre-merge hook for local_rules.xml.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from .service import Converter, Workspace, detect_format, load_settings

BOLD, DIM, RED, YELLOW, CYAN, GREEN, RESET = (
    "\033[1m", "\033[2m", "\033[31m", "\033[33m", "\033[36m", "\033[32m", "\033[0m"
)
SEVERITY_COLOR = {"error": RED, "warning": YELLOW, "info": CYAN}


def _no_color() -> bool:
    return not sys.stdout.isatty() or os.environ.get("NO_COLOR")


def paint(text: str, color: str) -> str:
    return text if _no_color() else f"{color}{text}{RESET}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sigmaforge", description=__doc__.splitlines()[0])
    parser.add_argument("--settings", default=None, help="path to settings.yml")
    parser.add_argument("--base-dir", default=os.environ.get("SIGMAFORGE_HOME", "."))
    sub = parser.add_subparsers(dest="command", required=True)

    convert = sub.add_parser("convert", help="convert rules between formats")
    convert.add_argument("input", help="file to read, or - for stdin")
    convert.add_argument("-f", "--from", dest="source", default="auto",
                         choices=["auto", "sigma", "wazuh-xml", "wazuh5-yaml", "elastalert2"])
    convert.add_argument("-t", "--to", dest="target", required=True,
                         choices=["sigma", "wazuh-xml", "wazuh5-yaml", "elastalert2"])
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
                      choices=["sigma", "wazuh-xml", "wazuh5-yaml", "elastalert2"])
    deps.add_argument("--context", nargs="*", default=[], metavar="PATH",
                      help="rules to resolve if_sid/if_group against, without converting them (e.g. /var/ossec/ruleset/rules). Directories are walked.")
    deps.add_argument("--json", action="store_true")
    deps.add_argument("--markdown", action="store_true")
    deps.add_argument("-o", "--output", default="-")
    deps.add_argument("--fail-on-blocker", action="store_true")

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
    serve.add_argument("--reload", action="store_true")
    return parser


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


SEVERITY_HEADING = {
    "blocker": ("Must resolve", RED),
    "attention": ("Confirm before deploy", YELLOW),
    "info": ("For your information", CYAN),
}


def print_dependencies(report, stream=sys.stderr) -> None:
    """The Dependencies section, coloured by severity.

    Goes to stderr so `sigmaforge convert ... > rules.xml` still produces a
    clean file while the analyst reads the notes on screen.
    """
    if report is None:
        return
    items = report.sorted_items()
    if not items:
        print(paint("Dependencies: nothing to flag for this conversion.", GREEN), file=stream)
        return
    counts = report.counts
    print("", file=stream)
    print(paint(f"Dependencies ({report.source_format} -> {report.target_format})", BOLD), file=stream)
    print(paint(f"{counts['blocker']} to resolve, {counts['attention']} to confirm, "
                f"{counts['info']} for information", DIM), file=stream)
    for severity in ("blocker", "attention", "info"):
        group = [i for i in items if i.severity == severity]
        if not group:
            continue
        heading, colour = SEVERITY_HEADING[severity]
        print("", file=stream)
        print(paint(f"{heading}:", colour), file=stream)
        for item in group:
            print(f"  - {paint('[' + item.code + ']', colour)} {item.note}", file=stream)
            if item.detail:
                print(paint(f"      check: {item.detail}", DIM), file=stream)
            if item.rules:
                shown = ", ".join(item.rules[:6])
                more = f" (+{len(item.rules) - 6} more)" if len(item.rules) > 6 else ""
                print(paint(f"      rules: {shown}{more}", DIM), file=stream)
    print("", file=stream)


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
        with open(args.output, "w", encoding="utf-8") as handle:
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
    else:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(result.output)
        stats = result.stats
        print(paint(
            f"wrote {args.output}: {stats['rules_in']} in -> {stats['rules_out']} out "
            f"({stats['source_format']} -> {stats['target_format']})", GREEN), file=sys.stderr)
    if result.stats.get("unmapped_fields"):
        print(paint("unmapped fields: " + ", ".join(result.stats["unmapped_fields"]), YELLOW), file=sys.stderr)

    report = result.dependencies
    if report is not None and args.deps_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.deps_out)), exist_ok=True)
        with open(args.deps_out, "w", encoding="utf-8") as handle:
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


def cmd_lint(args, converter: Converter) -> int:
    workspace = Workspace(converter)
    workspace.load_paths(args.paths)
    report = workspace.lint()
    ranks = {"info": 0, "warning": 1, "error": 2}
    minimum = ranks[args.min_severity]
    findings = [f for f in report.findings if ranks[f.severity] >= minimum]

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for error in workspace.errors:
            print(paint(f"load error  {error}", RED))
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

    if args.fail_on == "never":
        return 0
    threshold = ranks[args.fail_on]
    return 1 if any(ranks[f.severity] >= threshold for f in report.findings) else 0


def cmd_graph(args, converter: Converter) -> int:
    workspace = Workspace(converter)
    workspace.load_paths(args.paths)
    graph = workspace.graph()
    nodes = {n.id: n for n in graph.nodes}

    if args.rule:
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


def cmd_serve(args, converter: Converter) -> int:
    import uvicorn

    os.environ.setdefault("SIGMAFORGE_HOME", args.base_dir)
    print(paint(f"SigmaForge on http://{args.host}:{args.port}", GREEN))
    uvicorn.run("sigmaforge.api:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings(args.settings) if args.settings else load_settings(
        os.path.join(args.base_dir, "config/settings.yml")
    )
    converter = Converter(settings, base_dir=args.base_dir)
    handlers = {
        "convert": cmd_convert,
        "deps": cmd_deps,
        "lint": cmd_lint,
        "graph": cmd_graph,
        "logtest": cmd_logtest,
        "serve": cmd_serve,
    }
    return handlers[args.command](args, converter)


if __name__ == "__main__":
    raise SystemExit(main())
