"""The ElastAlert2 reader. What each query means was checked on an OpenSearch server (WAZUH5.md)."""
import json

import pytest

from sigmaforge import lucene, migrate
from sigmaforge.condition import And, Not, Or
from sigmaforge.service import Converter


@pytest.fixture(scope="module")
def conv():
    return Converter()


def text(node):
    if isinstance(node, Not):
        return f"-{text(node.node)}"
    if isinstance(node, (And, Or)):
        return "(" + (" & " if isinstance(node, And) else " | ").join(text(n) for n in node.nodes) + ")"
    return f"{node.field} {node.operator} {'/'.join(node.values)}" + ("!" if "ci" in (node.flavor or "") else "")


def read(query, **options):
    notes = []
    return text(lucene.parse(query, notes, **options)), [n[0] for n in notes]


@pytest.mark.parametrize("query, expected", [
    ("a:x AND b:y", "(a equals x & b equals y)"),
    ("a:(x OR y)", "a equals x/y"),
    ("a:(*x* AND *y*)", "(a contains x & a contains y)"),
    ("a:x AND NOT (b:y OR c:z)", "(a equals x & -b equals y & -c equals z)"),
    ("a:x AND NOT (b:y AND c:z)", "(a equals x & (-b equals y | -c equals z))"),
    ("a:x b:y", "(a equals x | b equals y)"),
    ("+a:x -b:y", "(a equals x & -b equals y)"),
    ("a:x && !b:y || c:z", "(a equals x & -b equals y)"),
    (r"a:one\ two", "a equals one two"),
    ("a:(one two)", "a equals one two"),
    (r"a:C\:\\x\\*", "a startswith C:\\x\\"),
    (r"a:b\*", "a equals b*"),
    ("a:b*c", "a re ^b.*c$"),
    ("a:\\u0070z", "a equals pz"),
    ("a:/.*[Cc][Mm][Dd]\\.[Ee][Xx][Ee]/", "a endswith cmd.exe!"),
    ("a:/(x|.*y)/", "a re ^x$/y$"),
    ("a:/x+?y/", "a re ^x*y$"),
    ("_exists_:a AND b:*", "(a exists true & b exists true)"),
    ("a:[5 TO 9}", "(a gte 5 & a lt 9)"),
    ("a:>=5", "a gte 5"),
    ("a.keyword:x^2", "a equals x"),
])
def test_queries(query, expected):
    assert read(query)[0] == expected


def test_lucene_has_no_precedence_between_and_and_or():
    """`a AND b OR c` requires a and b; c changes nothing. The rule's owner is told."""
    tree, notes = read("a:x AND b:y OR c:z")
    assert tree == "(a equals x & b equals y)" and notes == ["EA-PRECEDENCE"]
    assert read("a:x OR NOT b:y") == ("(a equals x & -b equals y)", ["EA-OR-NOT"])


def test_what_never_worked_is_read_as_meant_and_says_so():
    assert read('a:"*x*"') == ("a contains x", ["EA-QUOTED-WILDCARD"])
    assert read('a:/^x.*/') == ("a startswith x", ["EA-REGEX-MEANT"])


@pytest.mark.parametrize("query", ["a:(x", "a:x)", "a:/x", 'a:"x', "a:", "AND a:x", "a:*/x*", "a:x:y", "()", "a:(x or y)",
                                   "a:/(x/", "a:/x{/", r"a:/\powershell/", r"a:C\users", "a:/(?=x)y/"])
def test_queries_the_indexer_refuses(query):
    with pytest.raises(lucene.QueryError) as failure:
        lucene.parse(query)
    assert failure.value.broken


@pytest.mark.parametrize("query", ["word", "a:x word", "a:x~", "a*:x", "a:/x~y/"])
def test_queries_not_supported(query):
    with pytest.raises(lucene.QueryError) as failure:
        lucene.parse(query)
    assert not failure.value.broken


def test_deep_nesting_stops():
    with pytest.raises(lucene.QueryError):
        lucene.parse("(" * 500 + "a:x" + ")" * 500)


def test_every_filter_counts():
    """Only the first query of the list used to be read."""
    notes = []
    tree = lucene.read_filters([{"query": {"query_string": {"query": "a:x"}}}, {"term": {"b": 5}},
                                {"bool": {"should": [{"wildcard": {"c": "y*"}}, {"regexp": {"d": {"value": "z.*",
                                 "case_insensitive": True}}}], "must_not": {"terms": {"e": ["1", "2"]}}}}], notes)
    assert text(tree) == "(a equals x & b equals 5 & (c startswith y | d startswith z!) & -e equals 1/2)" and not notes


def test_should_beside_must_is_optional():
    notes = []
    tree = lucene.read_filter({"bool": {"must": [{"term": {"a": "x"}}], "should": [{"term": {"b": "y"}}]}}, notes)
    assert text(tree) == "a equals x" and notes[0][0] == "EA-PRECEDENCE"


HEAD = "name: Example\ntype: {}\nindex: wazuh-alerts-*\n{}filter:\n- query_string:\n    query: '{}'\n"
COUNT = "num_events: 5\ntimeframe: {minutes: 10}\n"
QUERY = "data.win.system.eventID:4625 AND data.win.eventdata.ipAddress:*"


def test_an_unknown_filter_gives_no_rule_in_any_format(conv):
    for target in ("wazuh5", "sigma", "wazuh-xml"):
        result = conv.convert(HEAD.format("any", "", "data.srcip:(1.2.3.4"), "elastalert2", target)
        assert "detection:" not in result.output and "<rule" not in result.output, target


def test_alternatives_become_rules_where_rules_only_and(conv):
    out = conv.convert(HEAD.format("any", "", "data.win.eventdata.image:*a.exe OR data.win.eventdata.commandLine:*b*"),
                       "elastalert2", "wazuh-xml").output
    assert out.count("<rule ") == 2 and 'name="win.eventdata.image"' in out and "data.win" not in out


def test_query_outside_filter_is_read_and_reported(conv):
    broken = HEAD.format("any", "", "data.win.eventdata.image:*a.exe").replace("filter:\n- ", "-query:\n  ")
    result = conv.convert(broken, "elastalert2", "wazuh5")
    assert "process.executable|endswith: a.exe" in result.output
    assert any(i.code == "EA-NO-FILTER" for i in result.dependencies.items)


def test_always_true_alternative_is_reported(conv):
    result = conv.convert(HEAD.format("any", "", "data.win.eventdata.commandLine:(*x OR *)"), "elastalert2", "wazuh5")
    assert any(i.code == "EA-ANY-VALUE" for i in result.dependencies.items)


def test_frequency_becomes_a_rule_and_a_monitor(conv):
    result = conv.convert(HEAD.format("frequency", COUNT, QUERY), "elastalert2", "wazuh5")
    monitor = json.loads(result.monitors[0]["text"])
    tag = monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1]["terms"]["wazuh.rule.tags"][0]
    assert tag in result.output and "level: informational" in result.output
    assert monitor["monitor_type"] == "query_level_monitor"
    assert monitor["triggers"][0]["query_level_trigger"]["condition"]["script"]["source"] == "ctx.results[0].hits.total.value >= 5"
    assert result.stats["rules_in"] == 1 and result.stats["monitors_out"] == 1 and result.stats["rules_out"] == 0


def test_frequency_with_query_key_counts_per_value(conv):
    result = conv.convert(HEAD.format("frequency", COUNT + "query_key: agent.name\n", QUERY), "elastalert2", "wazuh5")
    monitor = json.loads(result.monitors[0]["text"])
    assert monitor["monitor_type"] == "bucket_level_monitor" and "wazuh.agent.name" in json.dumps(monitor)


def test_frequency_over_a_wazuh_rule_counts_its_findings(conv):
    result = conv.convert(HEAD.format("frequency", COUNT, "rule.id:5710"), "elastalert2", "wazuh5")
    assert "wazuh4.rule-5710" in result.monitors[0]["text"] and "wazuh4.rule-5710" in result.output


def test_a_rule_number_is_not_called_a_defect(conv):
    """ElastAlert reads alerts, so rule.id works there. It only has no counterpart in Wazuh 5."""
    rules, _, _ = conv.read(HEAD.format("any", "", "rule.id:5710"), "elastalert2", "t.yml")
    assert migrate.run(conv, rules).rows[0]["reason_key"] == "alert"


def test_blacklist_is_a_condition(conv):
    rule = HEAD.format("blacklist", "compare_key: data.win.eventdata.image\nblacklist: [a.exe, b.exe]\n",
                       "data.win.system.eventID:1")
    assert "a.exe" in conv.convert(rule, "elastalert2", "wazuh5").output


def test_single_event_rule_is_part_of_what_to_load(conv):
    rules, _, _ = conv.read(HEAD.format("frequency", COUNT, QUERY), "elastalert2", "t.yml")
    done = migrate.run(conv, rules)
    assert done.to_load(own_only=True)["rules"] == 1 and done.to_load()["monitors"] == 1
    names = [n for n, _ in done.files(own_only=True)]
    assert any(n.startswith("rules/") for n in names) and any(n.startswith("monitors/") for n in names)


def test_global_frequency_counts_over_all_agents(conv):
    result = conv.convert('<group name="x,"><rule id="100900" level="10" frequency="8" timeframe="120"><if_matched_sid>5710'
                          "</if_matched_sid><global_frequency /><description>d</description></rule></group>", "wazuh-xml", "wazuh5")
    assert json.loads(result.monitors[0]["text"])["monitor_type"] == "query_level_monitor"


def test_malformed_settings_and_huge_queries_are_survived(conv):
    for extra in ("num_events: x\ntimeframe: {minutes: y}\n", "num_events: 5\ntimeframe: 5\n", "num_events: [1]\n"):
        assert conv.convert(HEAD.format("frequency", extra, QUERY), "elastalert2", "wazuh5").output == ""
    with pytest.raises(lucene.QueryError):
        lucene.parse("a:(" + " OR ".join(f"x{i}" for i in range(20000)) + ")")


@pytest.mark.parametrize("query, expected", [
    ("data.win.eventdata.eventType:SetValue", "event.action: registry-value-modified"),
    ("data.win.eventdata.eventType:/[Ss][Ee][Tt][Vv][Aa][Ll][Uu][Ee]/", "event.action: registry-value-modified"),
    ("data.win.eventdata.eventType:(CreateKey OR DeleteKey)", "registry-key-created"),
])
def test_sysmon_eventtype_is_stored_rewritten_on_5(conv, query, expected):
    """5.0.0's windows-sysmon decoder overwrites EventType in event.action (lab VM end-to-end run)."""
    out = conv.convert(HEAD.format("any", "", query + " AND data.win.eventdata.targetObject:*Run*"),
                       "elastalert2", "wazuh5").output
    assert expected in out and "SetValue" not in out and "[sS][eE][tT]" not in out


def test_two_tests_on_one_field_both_survive(conv):
    """A case-folded `contains` and an exact value on one field are two tests; one was dropped (lab VM run)."""
    rule = HEAD.format("any", "", "data.win.eventdata.commandLine:/.*[Ss]et[Nn]otify.*/ AND data.win.eventdata.commandLine:cmd.exe")
    out = conv.convert(rule, "elastalert2", "wazuh5").output
    assert "process.command_line|re: '[Ss]et[Nn]otify'" in out
    assert "process.command_line: cmd.exe" in out
