"""Safe reading of untrusted text: YAML that cannot blow up, and bytes in the encodings rule files come in.

libyaml is used when PyYAML was built with it: the same documents, several times faster. A folder of the
public Sigma rules is thousands of files."""

from __future__ import annotations

import codecs
from typing import Any, Iterator

import yaml

LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

# A few lines of nested aliases stand for billions of values, and an alias can contain itself. Both load
# at once and then hang whatever walks them. The largest public Sigma rule has a few thousand values.
MAX_VALUES = 200_000


def load_all(text: str) -> Iterator[Any]:
    """Every document in `text`. Raises yaml.YAMLError for anything that cannot be read."""
    try:
        for doc in yaml.load_all(text, Loader=LOADER):
            _check_size(doc)
            yield doc
    except RecursionError:
        raise yaml.YAMLError("the document is nested too deeply") from None
    except ValueError as exc:               # a date such as 2024-13-45
        raise yaml.YAMLError(str(exc)) from exc


def _check_size(doc: Any) -> None:
    seen, todo = 0, [doc]
    while todo:
        value = todo.pop()
        seen += 1
        if isinstance(value, dict):
            todo.extend(value.values())
        elif isinstance(value, list):
            todo.extend(value)
        if seen + len(todo) > MAX_VALUES:
            raise yaml.YAMLError(f"the document stands for more than {MAX_VALUES:,} values, or an alias in it "
                                 "contains itself")


def decode(data: bytes) -> str:
    """UTF-8 first, then what Windows tools write: UTF-16 from PowerShell's `>`, or the old code page."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def read_text(path: str) -> str:
    with open(path, "rb") as handle:
        return decode(handle.read()).replace("\r\n", "\n")
