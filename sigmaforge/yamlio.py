"""Safe YAML reading, with libyaml when PyYAML was built with it: the same documents, several times faster.
A folder of the public Sigma rules is thousands of files."""

from __future__ import annotations

from typing import Any, Iterator

import yaml

LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def load_all(text: str) -> Iterator[Any]:
    return yaml.load_all(text, Loader=LOADER)
