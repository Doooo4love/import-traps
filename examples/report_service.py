"""Report service -- deliberately trap-laden, do not copy.

Every import here looks reasonable in a quick test and bites
later: a star import overwriting a local helper, sys.path
surgery, a silent optional-dependency fallback used unguarded,
network work at import time, a relative import in a file that
also runs as a script. Run import-traps on this file to see
each one explained.
"""

import importlib
import json
import os
import sys
from typing import List

import requests
import utils
from billing import CONFIG
from helpers import *

# Defined before the star import above would be worse; this one
# is defined after it and then shadowed by a re-import below.
TAX_RATE = 0.2


def render(rows):
    return "\n".join(str(row) for row in rows)


# Star import after render() is defined: if helpers exports a
# render, it silently replaces the one above.
from formatters import *

# sys.path surgery: what "import utils" finds now depends on
# the directory this process was started from.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "vendor"))

# Silent fallback: if ujson is missing, the name is never bound
# and the first use below is a NameError, not an ImportError.
try:
    import ujson
except ImportError:
    pass

# The other optional-import shape: bound to None, used unguarded.
try:
    import orjson
except ImportError:
    orjson = None


def dump(payload):
    return orjson.dumps(payload)


# Broad except: this also swallows bugs inside fastjson itself.
try:
    import fastjson
except Exception:
    fastjson = None

# Network work at import time: every importer pays for this,
# including test collection.
RATES = requests.get("https://rates.example.com/latest").json()
SETTINGS_TEXT = open("settings.toml").read()

# Mutating a from-imported dict mutates billing's shared CONFIG.
CONFIG["currency"] = "EUR"
CONFIG.update({"locale": "en_GB"})

# Dynamic import with a name built at runtime.
PLUGIN_NAME = os.environ.get("REPORT_PLUGIN", "default_plugin")
plugin = importlib.import_module(PLUGIN_NAME)

# A relative import that cannot work: no package argument.
legacy = importlib.import_module(".legacy")

# Reloading in place: old references keep the old module.
importlib.reload(json)

# sys.modules edited by hand.
sys.modules["report_alias"] = sys.modules[__name__]


def load_all(names: List[str]):
    results = []
    for name in names:
        # Import inside a loop, and inside a function.
        import csv

        results.append((name, csv))
    return results


class Report:
    # Class-body import: methods cannot see bare "re".
    import re

    def slug(self, title):
        return re.sub(r"\W+", "-", title.lower())


# A local named like a standard library module.
json_payload = {"ok": True}
random = 42
# Rebinding an imported name: os is a dict from here on.
os = {}

# Re-import shadowing the earlier definition of render's friend.
import render as render_module
from templates import render

# Duplicate import.
import os

# Redundant alias, private import, builtin shadowing.
import pathlib as pathlib
from billing import _internal_cache
from converters import rows as list

# Submodule attribute that was never imported here.
import billing.invoices

invoice_total = billing.taxes.compute(TAX_RATE)

# Conditional import: two different implementations, one name.
if sys.version_info >= (3, 11):
    from tomllib import loads as toml_loads
else:
    from tomli import loads as toml_loads

# Relative and absolute spellings of the same module.
from . import formatters
import formatters as formatters_abs

# Import after other code, and an import nobody uses.
import base64
import hashlib

digest = hashlib.sha256(SETTINGS_TEXT.encode()).hexdigest()


def main():
    print(render([dump({"rates": RATES})]))
    print(utils, plugin, legacy, digest, json_payload, random)
    print(toml_loads, formatters, formatters_abs)
    print(load_all(["a"]), invoice_total, render_module)
    print(pathlib, _internal_cache, list, fastjson)


if __name__ == "__main__":
    main()
