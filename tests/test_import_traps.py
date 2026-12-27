import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from import_traps import RULES, main, scan_file, scan_text  # noqa: E402


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class SyntaxErrorRule(unittest.TestCase):
    def test_unparseable(self):
        self.assertIn("IT001", codes("def broken(:\n"))

    def test_parseable_clean(self):
        self.assertEqual([], codes("x = 1\n"))

    def test_syntax_error_is_error_with_position(self):
        findings = scan_text("def broken(:\n")
        self.assertEqual("error", findings[0].severity)
        self.assertEqual(1, findings[0].line)
        self.assertGreaterEqual(findings[0].col, 1)
        self.assertEqual("syntax-error", findings[0].rule)

    def test_future_import_not_at_top(self):
        src = "x = 1\nfrom __future__ import annotations\n"
        findings = scan_text(src)
        self.assertIn("IT001", [f.code for f in findings])
        self.assertIn("__future__", findings[0].message)

    def test_future_import_at_top_ok(self):
        src = ("from __future__ import annotations\n"
               "x = 1\nprint(x)\n")
        self.assertNotIn("IT001", codes(src))

    def test_future_after_docstring_ok(self):
        src = ('"""Doc."""\n'
               "from __future__ import annotations\n"
               "x = 1\n")
        self.assertNotIn("IT001", codes(src))

    def test_star_import_in_function_is_syntax_error(self):
        src = "def f():\n    from os import *\n"
        self.assertIn("IT001", codes(src))


class StarImport(unittest.TestCase):
    def test_star_import(self):
        self.assertIn("IT002", codes("from helpers import *\n"))

    def test_explicit_import_ok(self):
        src = "from helpers import render\nprint(render)\n"
        self.assertNotIn("IT002", codes(src))

    def test_star_in_init_without_all(self):
        found = codes("from .core import *\n",
                      filename="pkg/__init__.py")
        self.assertIn("IT003", found)
        self.assertNotIn("IT002", found)

    def test_star_in_init_with_all_ok(self):
        src = "__all__ = ['render']\nfrom .core import *\n"
        found = codes(src, filename="pkg/__init__.py")
        self.assertNotIn("IT003", found)
        self.assertNotIn("IT002", found)

    def test_star_outside_init_not_it003(self):
        self.assertNotIn("IT003",
                         codes("from helpers import *\n"))


class SysPathMutation(unittest.TestCase):
    def test_append(self):
        src = "import sys\nsys.path.append('/tmp/x')\nprint(sys)\n"
        self.assertIn("IT004", codes(src))

    def test_insert_zero(self):
        src = "import sys\nsys.path.insert(0, 'vendor')\n"
        self.assertIn("IT004", codes(src))

    def test_aug_assign(self):
        src = "import sys\nsys.path += ['vendor']\n"
        self.assertIn("IT004", codes(src))

    def test_alias(self):
        src = "import sys as system\nsystem.path.append('x')\n"
        self.assertIn("IT004", codes(src))

    def test_from_import_path(self):
        src = "from sys import path\npath.append('x')\n"
        self.assertIn("IT004", codes(src))

    def test_reading_path_ok(self):
        src = "import sys\nprint(sys.path)\n"
        self.assertNotIn("IT004", codes(src))


class SilentFallback(unittest.TestCase):
    def test_except_pass(self):
        src = ("try:\n    import ujson\n"
               "except ImportError:\n    pass\n")
        self.assertIn("IT005", codes(src))

    def test_module_not_found_pass(self):
        src = ("try:\n    import ujson\n"
               "except ModuleNotFoundError:\n    pass\n")
        self.assertIn("IT005", codes(src))

    def test_fallback_import_ok(self):
        src = ("try:\n    import ujson as json_impl\n"
               "except ImportError:\n"
               "    import json as json_impl\n"
               "print(json_impl)\n")
        self.assertNotIn("IT005", codes(src))

    def test_reraise_ok(self):
        src = ("try:\n    import ujson\n"
               "except ImportError:\n    raise\n")
        self.assertNotIn("IT005", codes(src))

    def test_none_assignment_not_silent(self):
        src = ("try:\n    import ujson\n"
               "except ImportError:\n    ujson = None\n"
               "print(ujson)\n")
        self.assertNotIn("IT005", codes(src))


class OptionalImportNone(unittest.TestCase):
    SRC = ("try:\n    import orjson\n"
           "except ImportError:\n    orjson = None\n")

    def test_unguarded_attribute_use(self):
        src = self.SRC + "data = orjson.dumps({})\nprint(data)\n"
        self.assertIn("IT006", codes(src))

    def test_unguarded_call(self):
        src = ("try:\n    from fast import encode\n"
               "except ImportError:\n    encode = None\n"
               "print(encode({}))\n")
        self.assertIn("IT006", codes(src))

    def test_guarded_use_ok(self):
        src = self.SRC + ("if orjson is not None:\n"
                          "    print(orjson.dumps({}))\n")
        self.assertNotIn("IT006", codes(src))

    def test_early_raise_guard_ok(self):
        src = self.SRC + ("if orjson is None:\n"
                          "    raise RuntimeError('need orjson')\n"
                          "print(orjson.dumps({}))\n")
        self.assertNotIn("IT006", codes(src))

    def test_and_guard_ok(self):
        src = self.SRC + "print(orjson and orjson.dumps({}))\n"
        self.assertNotIn("IT006", codes(src))

    def test_plain_import_use_ok(self):
        src = "import json\nprint(json.dumps({}))\n"
        self.assertNotIn("IT006", codes(src))


class DynamicImport(unittest.TestCase):
    def test_import_module_variable(self):
        src = ("import importlib\nname = 'x'\n"
               "mod = importlib.import_module(name)\nprint(mod)\n")
        self.assertIn("IT007", codes(src))

    def test_dunder_import_variable(self):
        src = "name = 'x'\nmod = __import__(name)\nprint(mod)\n"
        self.assertIn("IT007", codes(src))

    def test_import_module_fstring(self):
        src = ("import importlib\nkind = 'a'\n"
               "mod = importlib.import_module(f'plugins.{kind}')\n"
               "print(mod)\n")
        self.assertIn("IT007", codes(src))

    def test_literal_ok(self):
        src = ("import importlib\n"
               "mod = importlib.import_module('json')\n"
               "print(mod)\n")
        self.assertNotIn("IT007", codes(src))
        self.assertNotIn("IT035", codes(src))

    def test_relative_without_package(self):
        src = ("import importlib\n"
               "mod = importlib.import_module('.legacy')\n"
               "print(mod)\n")
        found = codes(src)
        self.assertIn("IT035", found)
        self.assertNotIn("IT007", found)

    def test_relative_with_package_ok(self):
        src = ("import importlib\n"
               "mod = importlib.import_module('.legacy', "
               "package=__package__)\nprint(mod)\n")
        self.assertNotIn("IT035", codes(src))


class ImportInLoop(unittest.TestCase):
    def test_for_loop(self):
        src = ("for name in ['a']:\n    import json\n"
               "    print(json, name)\n")
        self.assertIn("IT008", codes(src))

    def test_while_loop(self):
        src = ("done = False\nwhile not done:\n"
               "    import json\n    done = True\n"
               "print(json)\n")
        self.assertIn("IT008", codes(src))

    def test_import_before_loop_ok(self):
        src = ("import json\nfor name in ['a']:\n"
               "    print(json.dumps(name))\n")
        self.assertNotIn("IT008", codes(src))

    def test_function_inside_loop_import_not_loop(self):
        src = ("for name in ['a']:\n"
               "    def load():\n"
               "        import json\n"
               "        return json\n"
               "    print(load, name)\n")
        self.assertNotIn("IT008", codes(src))


class ImportTimeSideEffect(unittest.TestCase):
    def test_requests_at_top(self):
        src = ("import requests\n"
               "data = requests.get('https://example.com')\n"
               "print(data)\n")
        self.assertIn("IT009", codes(src))

    def test_open_at_top(self):
        src = "text = open('settings.toml').read()\nprint(text)\n"
        self.assertIn("IT009", codes(src))

    def test_socket_at_top(self):
        src = ("import socket\n"
               "sock = socket.create_connection(('h', 80))\n"
               "print(sock)\n")
        self.assertIn("IT009", codes(src))

    def test_subprocess_at_top(self):
        src = ("import subprocess\n"
               "out = subprocess.run(['ls'])\nprint(out)\n")
        self.assertIn("IT009", codes(src))

    def test_inside_function_ok(self):
        src = ("import requests\n"
               "def fetch():\n"
               "    return requests.get('https://example.com')\n"
               "print(fetch)\n")
        self.assertNotIn("IT009", codes(src))

    def test_under_main_guard_ok(self):
        src = ("import requests\n"
               "if __name__ == '__main__':\n"
               "    print(requests.get('https://example.com'))\n")
        self.assertNotIn("IT009", codes(src))

    def test_plain_assignment_ok(self):
        self.assertNotIn("IT009", codes("x = 1 + 2\nprint(x)\n"))


class StdlibShadowingFilename(unittest.TestCase):
    def test_json_py(self):
        found = codes("x = 1\n", filename="json.py")
        self.assertIn("IT010", found)

    def test_typing_py_in_dir(self):
        found = codes("x = 1\n", filename="src/typing.py")
        self.assertIn("IT010", found)

    def test_random_py_is_error(self):
        findings = scan_text("x = 1\n", filename="random.py")
        self.assertEqual("error", findings[0].severity)

    def test_normal_name_ok(self):
        self.assertNotIn("IT010",
                         codes("x = 1\n", filename="reports.py"))

    def test_stdin_ok(self):
        self.assertNotIn("IT010", codes("x = 1\n"))


class RelativeImportInScript(unittest.TestCase):
    def test_relative_with_main_guard(self):
        src = ("from . import helpers\n"
               "print(helpers)\n"
               "if __name__ == '__main__':\n    print('go')\n")
        self.assertIn("IT011", codes(src))

    def test_relative_without_main_guard_ok(self):
        src = "from . import helpers\nprint(helpers)\n"
        self.assertNotIn("IT011", codes(src))

    def test_absolute_with_main_guard_ok(self):
        src = ("import json\nprint(json)\n"
               "if __name__ == '__main__':\n    print('go')\n")
        self.assertNotIn("IT011", codes(src))

    def test_main_module_ok(self):
        src = ("from . import helpers\nprint(helpers)\n"
               "if __name__ == '__main__':\n    print('go')\n")
        self.assertNotIn(
            "IT011", codes(src, filename="pkg/__main__.py"))


class DuplicateAndReimport(unittest.TestCase):
    def test_duplicate(self):
        src = "import os\nimport os\nprint(os)\n"
        self.assertIn("IT012", codes(src))

    def test_duplicate_from_import(self):
        src = ("from os import path\nfrom os import path\n"
               "print(path)\n")
        self.assertIn("IT012", codes(src))

    def test_single_ok(self):
        src = "import os\nprint(os)\n"
        self.assertNotIn("IT012", codes(src))
        self.assertNotIn("IT013", codes(src))

    def test_reimport_different_source(self):
        src = ("from alpha import render\n"
               "from beta import render\nprint(render)\n")
        found = codes(src)
        self.assertIn("IT013", found)
        self.assertNotIn("IT012", found)

    def test_import_shadows_function(self):
        src = ("def render(rows):\n    return rows\n"
               "from templates import render\nprint(render)\n")
        self.assertIn("IT013", codes(src))

    def test_import_shadows_assignment(self):
        src = "render = lambda rows: rows\nimport render\nprint(render)\n"
        self.assertIn("IT013", codes(src))

    def test_conditional_fallback_not_reimport(self):
        src = ("try:\n    import ujson as json_impl\n"
               "except ImportError:\n"
               "    import json as json_impl\n"
               "print(json_impl)\n")
        self.assertNotIn("IT013", codes(src))
        self.assertNotIn("IT012", codes(src))


class ImportShadowsBuiltin(unittest.TestCase):
    def test_alias_list(self):
        src = "import converters as list\nprint(list)\n"
        self.assertIn("IT014", codes(src))

    def test_from_import_dict(self):
        src = "from converters import rows as dict\nprint(dict)\n"
        self.assertIn("IT014", codes(src))

    def test_bound_builtin_name(self):
        src = "from converters import type\nprint(type)\n"
        self.assertIn("IT014", codes(src))

    def test_normal_alias_ok(self):
        src = "import converters as conv\nprint(conv)\n"
        self.assertNotIn("IT014", codes(src))


class SubmoduleAttribute(unittest.TestCase):
    def test_unimported_submodule(self):
        src = ("import billing.invoices\n"
               "total = billing.taxes.compute(1)\nprint(total)\n")
        self.assertIn("IT015", codes(src))

    def test_imported_submodule_ok(self):
        src = ("import billing.invoices\n"
               "total = billing.invoices.compute(1)\n"
               "print(total)\n")
        self.assertNotIn("IT015", codes(src))

    def test_both_imported_ok(self):
        src = ("import billing.invoices\nimport billing.taxes\n"
               "print(billing.taxes.compute(1))\n")
        self.assertNotIn("IT015", codes(src))

    def test_bare_attribute_ok(self):
        src = ("import billing.invoices\n"
               "print(billing.version)\n")
        self.assertNotIn("IT015", codes(src))

    def test_os_attribute_ok(self):
        src = "import os.path\nprint(os.environ.get('HOME'))\n"
        self.assertNotIn("IT015", codes(src))


class FromImportMutableMutated(unittest.TestCase):
    def test_item_assignment(self):
        src = ("from billing import CONFIG\n"
               "CONFIG['currency'] = 'EUR'\nprint(CONFIG)\n")
        self.assertIn("IT016", codes(src))

    def test_update_call(self):
        src = ("from billing import CONFIG\n"
               "CONFIG.update({'a': 1})\nprint(CONFIG)\n")
        self.assertIn("IT016", codes(src))

    def test_append_call(self):
        src = ("from registry import HANDLERS\n"
               "HANDLERS.append(print)\nprint(HANDLERS)\n")
        self.assertIn("IT016", codes(src))

    def test_read_only_ok(self):
        src = ("from billing import CONFIG\n"
               "print(CONFIG['currency'])\n")
        self.assertNotIn("IT016", codes(src))

    def test_local_list_mutation_ok(self):
        src = "items = []\nitems.append(1)\nprint(items)\n"
        self.assertNotIn("IT016", codes(src))


class LateImportInFunction(unittest.TestCase):
    def test_function_import_is_info(self):
        src = ("def load():\n    import json\n"
               "    return json\nprint(load)\n")
        findings = [f for f in scan_text(src)
                    if f.code == "IT017"]
        self.assertEqual(1, len(findings))
        self.assertEqual("info", findings[0].severity)

    def test_module_import_ok(self):
        src = "import json\nprint(json)\n"
        self.assertNotIn("IT017", codes(src))


class ReloadUsage(unittest.TestCase):
    def test_importlib_reload(self):
        src = ("import importlib\nimport json\n"
               "importlib.reload(json)\nprint(json)\n")
        self.assertIn("IT018", codes(src))

    def test_bare_reload(self):
        src = "import json\nreload(json)\nprint(json)\n"
        self.assertIn("IT018", codes(src))

    def test_local_reload_function_ok(self):
        src = ("def reload(cache):\n    return cache\n"
               "print(reload({}))\n")
        self.assertNotIn("IT018", codes(src))

    def test_no_reload_ok(self):
        src = "import json\nprint(json.dumps({}))\n"
        self.assertNotIn("IT018", codes(src))


class StarOverwritesEarlier(unittest.TestCase):
    def test_star_after_definition(self):
        src = ("def render(rows):\n    return rows\n"
               "from formatters import *\nprint(render)\n")
        self.assertIn("IT019", codes(src))

    def test_star_after_assignment(self):
        src = "RATE = 1\nfrom formatters import *\nprint(RATE)\n"
        self.assertIn("IT019", codes(src))

    def test_star_at_top_ok(self):
        src = "from formatters import *\nRATE = 1\nprint(RATE)\n"
        self.assertNotIn("IT019", codes(src))


class ConditionalImport(unittest.TestCase):
    def test_if_else_different_sources(self):
        src = ("import sys\n"
               "if sys.version_info >= (3, 11):\n"
               "    from tomllib import loads\n"
               "else:\n"
               "    from tomli import loads\n"
               "print(loads)\n")
        found = codes(src)
        self.assertIn("IT020", found)
        self.assertNotIn("IT013", found)

    def test_same_source_both_branches_ok(self):
        src = ("import sys\n"
               "if sys.version_info >= (3, 11):\n"
               "    from tomllib import loads\n"
               "else:\n"
               "    from tomllib import loads\n"
               "print(loads)\n")
        self.assertNotIn("IT020", codes(src))

    def test_plain_import_ok(self):
        src = "from tomllib import loads\nprint(loads)\n"
        self.assertNotIn("IT020", codes(src))


class RelativeAbsoluteInconsistent(unittest.TestCase):
    def test_mixed_spellings(self):
        src = ("from . import formatters\n"
               "import formatters as absolute_formatters\n"
               "print(formatters, absolute_formatters)\n")
        self.assertIn("IT021", codes(src))

    def test_mixed_from_imports(self):
        src = ("from .utils import render\n"
               "from utils import parse\n"
               "print(render, parse)\n")
        self.assertIn("IT021", codes(src))

    def test_relative_only_ok(self):
        src = ("from . import formatters\n"
               "from .utils import render\n"
               "print(formatters, render)\n")
        self.assertNotIn("IT021", codes(src))

    def test_absolute_only_ok(self):
        src = ("import formatters\nfrom utils import render\n"
               "print(formatters, render)\n")
        self.assertNotIn("IT021", codes(src))


class RedundantAliasAndReexport(unittest.TestCase):
    def test_import_as_itself(self):
        src = "import pathlib as pathlib\nprint(pathlib)\n"
        self.assertIn("IT022", codes(src))

    def test_from_import_as_itself(self):
        src = ("from billing import render as render\n"
               "print(render)\n")
        self.assertIn("IT022", codes(src))

    def test_real_alias_ok(self):
        src = "import pathlib as pl\nprint(pl)\n"
        self.assertNotIn("IT022", codes(src))

    def test_reexport_without_all(self):
        src = "from .core import render as render\n"
        found = codes(src, filename="pkg/__init__.py")
        self.assertIn("IT027", found)
        self.assertNotIn("IT022", found)

    def test_reexport_with_all_ok(self):
        src = ("__all__ = ['render']\n"
               "from .core import render as render\n")
        found = codes(src, filename="pkg/__init__.py")
        self.assertNotIn("IT027", found)


class ImportedNameShadowedLater(unittest.TestCase):
    def test_assignment_shadows_import(self):
        src = "import os\nos = {}\nprint(os)\n"
        self.assertIn("IT023", codes(src))

    def test_parameter_shadows_import(self):
        src = ("import json\n"
               "def dump(json):\n    return json\n"
               "print(dump, json)\n")
        self.assertIn("IT023", codes(src))

    def test_for_target_shadows_import(self):
        src = ("import json\n"
               "for json in ['a']:\n    print(json)\n")
        self.assertIn("IT023", codes(src))

    def test_no_shadow_ok(self):
        src = "import os\nprint(os.getcwd())\n"
        self.assertNotIn("IT023", codes(src))

    def test_none_fallback_not_shadow(self):
        src = ("try:\n    import orjson\n"
               "except ImportError:\n    orjson = None\n"
               "print(orjson)\n")
        self.assertNotIn("IT023", codes(src))


class BroadExcept(unittest.TestCase):
    def test_except_exception(self):
        src = ("try:\n    import fastjson\n"
               "except Exception:\n    fastjson = None\n"
               "print(fastjson)\n")
        self.assertIn("IT024", codes(src))

    def test_bare_except(self):
        src = ("try:\n    import fastjson\n"
               "except:\n    fastjson = None\n"
               "print(fastjson)\n")
        self.assertIn("IT024", codes(src))

    def test_except_import_error_ok(self):
        src = ("try:\n    import fastjson\n"
               "except ImportError:\n    fastjson = None\n"
               "print(fastjson)\n")
        self.assertNotIn("IT024", codes(src))

    def test_broad_except_reraise_ok(self):
        src = ("try:\n    import fastjson\n"
               "except Exception:\n    raise\n")
        self.assertNotIn("IT024", codes(src))

    def test_broad_except_without_import_ok(self):
        src = ("try:\n    value = int('x')\n"
               "except Exception:\n    value = 0\nprint(value)\n")
        self.assertNotIn("IT024", codes(src))


class LazyModuleGetattr(unittest.TestCase):
    def test_module_getattr_is_info(self):
        src = ("__all__ = ['heavy']\n"
               "def __getattr__(name):\n"
               "    if name == 'heavy':\n"
               "        import heavy_module\n"
               "        return heavy_module\n"
               "    raise AttributeError(name)\n")
        findings = [f for f in scan_text(src)
                    if f.code == "IT025"]
        self.assertEqual(1, len(findings))
        self.assertEqual("info", findings[0].severity)

    def test_class_getattr_not_module(self):
        src = ("class C:\n"
               "    def __getattr__(self, name):\n"
               "        raise AttributeError(name)\n"
               "print(C)\n")
        self.assertNotIn("IT025", codes(src))

    def test_no_getattr_ok(self):
        self.assertNotIn("IT025", codes("x = 1\nprint(x)\n"))


class TypingImportAtRuntime(unittest.TestCase):
    def test_annotation_only(self):
        src = ("from typing import List\n"
               "def names(rows: List[str]):\n"
               "    return rows\nprint(names)\n")
        self.assertIn("IT026", codes(src))

    def test_import_typing_annotation_only(self):
        src = ("import typing\n"
               "def names(rows: typing.List[str]):\n"
               "    return rows\nprint(names)\n")
        self.assertIn("IT026", codes(src))

    def test_type_checking_guard_ok(self):
        src = ("from typing import TYPE_CHECKING\n"
               "if TYPE_CHECKING:\n"
               "    from typing import List\n"
               "def names(rows: 'List[str]'):\n"
               "    return rows\nprint(names, TYPE_CHECKING)\n")
        self.assertNotIn("IT026", codes(src))

    def test_runtime_use_ok(self):
        src = ("from typing import cast\n"
               "value = cast(int, '1')\nprint(value)\n")
        self.assertNotIn("IT026", codes(src))

    def test_non_typing_annotation_ok(self):
        src = ("from billing import Invoice\n"
               "def total(invoice: Invoice):\n"
               "    return invoice\nprint(total)\n")
        self.assertNotIn("IT026", codes(src))


class ImportNotAtTop(unittest.TestCase):
    def test_import_after_code(self):
        src = "x = 1\nimport json\nprint(json, x)\n"
        self.assertIn("IT028", codes(src))

    def test_import_at_top_ok(self):
        src = "import json\nx = 1\nprint(json, x)\n"
        self.assertNotIn("IT028", codes(src))

    def test_import_after_docstring_ok(self):
        src = '"""Doc."""\nimport json\nprint(json)\n'
        self.assertNotIn("IT028", codes(src))

    def test_import_after_all_ok(self):
        src = ("__all__ = ['x']\nimport json\n"
               "x = json\nprint(x)\n")
        self.assertNotIn("IT028", codes(src))

    def test_noqa_suppresses(self):
        src = ("x = 1\nimport json  # noqa: E402\n"
               "print(json, x)\n")
        self.assertNotIn("IT028", codes(src))

    def test_try_import_at_top_ok(self):
        src = ("try:\n    import ujson as json_impl\n"
               "except ImportError:\n"
               "    import json as json_impl\n"
               "import os\nprint(json_impl, os)\n")
        self.assertNotIn("IT028", codes(src))


class UnusedImport(unittest.TestCase):
    def test_unused(self):
        src = "import base64\nprint('hi')\n"
        self.assertIn("IT029", codes(src))

    def test_used_ok(self):
        src = "import base64\nprint(base64.b64encode(b'x'))\n"
        self.assertNotIn("IT029", codes(src))

    def test_unused_from_import(self):
        src = "from os import path\nprint('hi')\n"
        self.assertIn("IT029", codes(src))

    def test_noqa_suppresses(self):
        src = "import base64  # noqa\nprint('hi')\n"
        self.assertNotIn("IT029", codes(src))

    def test_init_reexport_ok(self):
        src = "from .core import render\n"
        self.assertNotIn(
            "IT029", codes(src, filename="pkg/__init__.py"))

    def test_future_import_ok(self):
        src = ("from __future__ import annotations\n"
               "x = 1\nprint(x)\n")
        self.assertNotIn("IT029", codes(src))

    def test_name_in_all_ok(self):
        src = ("import render_module\n"
               "__all__ = ['render_module']\n")
        self.assertNotIn("IT029", codes(src))


class SiblingImport(unittest.TestCase):
    def test_import_utils(self):
        src = "import utils\nprint(utils)\n"
        self.assertIn("IT030", codes(src))

    def test_from_config(self):
        src = "from config import SETTINGS\nprint(SETTINGS)\n"
        self.assertIn("IT030", codes(src))

    def test_stdlib_ok(self):
        src = "import json\nprint(json)\n"
        self.assertNotIn("IT030", codes(src))

    def test_relative_sibling_ok(self):
        src = "from . import utils\nprint(utils)\n"
        self.assertNotIn("IT030", codes(src))

    def test_third_party_ok(self):
        src = "import requests\nprint(requests)\n"
        self.assertNotIn("IT030", codes(src))


class EmptyInit(unittest.TestCase):
    def test_empty_init(self):
        self.assertIn("IT031",
                      codes("", filename="pkg/__init__.py"))

    def test_docstring_only_init(self):
        self.assertIn(
            "IT031",
            codes('"""Package."""\n',
                  filename="pkg/__init__.py"))

    def test_init_with_code_ok(self):
        src = "__all__ = ['x']\nx = 1\n"
        self.assertNotIn(
            "IT031", codes(src, filename="pkg/__init__.py"))

    def test_empty_regular_file_ok(self):
        self.assertNotIn("IT031",
                         codes("", filename="reports.py"))


class LocalShadowsStdlib(unittest.TestCase):
    def test_assignment_named_json(self):
        src = "json = {'ok': True}\nprint(json)\n"
        self.assertIn("IT032", codes(src))

    def test_parameter_named_random(self):
        src = "def pick(random):\n    return random\nprint(pick)\n"
        self.assertIn("IT032", codes(src))

    def test_for_target_named_email(self):
        src = ("for email in ['a@example.com']:\n"
               "    print(email)\n")
        self.assertIn("IT032", codes(src))

    def test_normal_name_ok(self):
        src = "payload = {'ok': True}\nprint(payload)\n"
        self.assertNotIn("IT032", codes(src))

    def test_imported_json_not_it032(self):
        src = "import json\nprint(json.dumps({}))\n"
        self.assertNotIn("IT032", codes(src))


class ImportInClassBody(unittest.TestCase):
    def test_class_import(self):
        src = ("class Report:\n    import re\n"
               "    def slug(self, title):\n"
               "        return re.sub(r'\\W+', '-', title)\n"
               "print(Report)\n")
        self.assertIn("IT033", codes(src))

    def test_module_import_ok(self):
        src = ("import re\nclass Report:\n"
               "    def slug(self, title):\n"
               "        return re.sub(r'\\W+', '-', title)\n"
               "print(Report)\n")
        self.assertNotIn("IT033", codes(src))

    def test_method_import_not_class(self):
        src = ("class Report:\n"
               "    def slug(self, title):\n"
               "        import re\n"
               "        return re.sub(r'\\W+', '-', title)\n"
               "print(Report)\n")
        self.assertNotIn("IT033", codes(src))


class FromImportPrivate(unittest.TestCase):
    def test_private_import(self):
        src = ("from billing import _internal_cache\n"
               "print(_internal_cache)\n")
        self.assertIn("IT034", codes(src))

    def test_public_import_ok(self):
        src = "from billing import render\nprint(render)\n"
        self.assertNotIn("IT034", codes(src))

    def test_relative_private_ok(self):
        src = ("from .billing import _internal_cache\n"
               "print(_internal_cache)\n")
        self.assertNotIn("IT034", codes(src))

    def test_dunder_ok(self):
        src = "from billing import __version__\nprint(__version__)\n"
        self.assertNotIn("IT034", codes(src))


class SysModulesMutation(unittest.TestCase):
    def test_write_entry(self):
        src = ("import sys\nimport json\n"
               "sys.modules['alias'] = json\nprint(sys)\n")
        self.assertIn("IT036", codes(src))

    def test_delete_entry(self):
        src = "import sys\ndel sys.modules['json']\nprint(sys)\n"
        self.assertIn("IT036", codes(src))

    def test_pop_entry(self):
        src = ("import sys\n"
               "old = sys.modules.pop('json', None)\n"
               "print(old)\n")
        self.assertIn("IT036", codes(src))

    def test_reading_ok(self):
        src = "import sys\nprint(sys.modules['json'])\n"
        self.assertNotIn("IT036", codes(src))


class Cli(unittest.TestCase):
    def _write(self, directory, name, text):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "clean.py",
                               "import json\nprint(json)\n")
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_warning_file_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "trappy.py",
                               "from helpers import *\n")
            rc, out, _err = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("IT002", out)
        self.assertIn("star-import", out)

    def test_info_only_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "info.py",
                               "import base64\nprint('hi')\n")
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("IT029", out)

    def test_missing_file_exit_two(self):
        rc, _out, err = run_cli(["/no/such/file.py"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_no_paths_exit_two(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(2, ctx.exception.code)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "trappy.py",
                               "from helpers import *\n")
            rc, out, _err = run_cli(["--json", path])
        self.assertEqual(1, rc)
        payload = json.loads(out)
        self.assertEqual(1, payload["files"])
        self.assertEqual("IT002",
                         payload["findings"][0]["code"])
        self.assertEqual("warning",
                         payload["findings"][0]["severity"])
        self.assertEqual(1, payload["summary"]["warning"])

    def test_format_json_output(self):
        rc, out, _err = run_cli(
            ["--format", "json", "-"],
            stdin_text="from helpers import *\n")
        self.assertEqual(1, rc)
        self.assertEqual("IT002",
                         json.loads(out)["findings"][0]["code"])

    def test_stdin(self):
        rc, out, _err = run_cli(
            ["-"], stdin_text="from helpers import *\n")
        self.assertEqual(1, rc)
        self.assertIn("<stdin>:1:1:", out)

    def test_stdin_clean(self):
        rc, out, _err = run_cli(["-"], stdin_text="x = 1\n")
        self.assertEqual(0, rc)
        self.assertIn("1 file(s)", out)

    def test_directory_recursive(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(tmp, "a.py", "from helpers import *\n")
            self._write(tmp, "sub/b.py", "import base64\n")
            self._write(tmp, "notes.txt", "from helpers import *\n")
            rc, out, _err = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("2 file(s)", out)
        self.assertIn("IT002", out)
        self.assertIn("IT029", out)

    def test_directory_skips_pycache(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(tmp, "a.py", "x = 1\n")
            self._write(tmp, "__pycache__/b.py",
                        "from helpers import *\n")
            rc, out, _err = run_cli([tmp])
        self.assertEqual(0, rc)
        self.assertIn("1 file(s)", out)

    def test_empty_directory_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_cli([tmp])
        self.assertEqual(2, rc)
        self.assertIn("no *.py files", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = self._write(tmp, "a.py", "x = 1\n")
            second = self._write(tmp, "b.py",
                                 "from helpers import *\n")
            rc, out, _err = run_cli([first, second])
        self.assertEqual(1, rc)
        self.assertIn("2 file(s)", out)

    def test_syntax_error_file_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "broken.py", "def broken(:\n")
            rc, out, _err = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("IT001", out)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(0, ctx.exception.code)

    def test_scan_file_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "json.py", "x = 1\n")
            findings = scan_file(path)
        self.assertIn("IT010", [f.code for f in findings])

    def test_finding_dict_shape(self):
        finding = scan_text("from helpers import *\n")[0]
        as_dict = finding.as_dict()
        self.assertEqual(
            {"file", "line", "col", "severity", "code", "rule",
             "message"}, set(as_dict))
        self.assertIn("IT002", str(finding))

    def test_rules_table_complete(self):
        self.assertEqual(36, len(RULES))
        for number in range(1, 37):
            self.assertIn("IT%03d" % number, RULES)

    def test_never_executes_scanned_code(self):
        # If this were executed it would raise / exit; scanning
        # only parses it.
        src = ("import os\nos._exit(1)\n"
               "raise RuntimeError('boom')\n")
        found = codes(src)
        self.assertIsInstance(found, list)

    def test_example_file_parses_and_flags(self):
        example = os.path.join(
            os.path.dirname(__file__), "..", "examples",
            "report_service.py")
        findings = scan_file(example)
        found = {f.code for f in findings}
        for expected in ("IT002", "IT004", "IT005", "IT006",
                         "IT007", "IT008", "IT009", "IT011",
                         "IT012", "IT013", "IT014", "IT015",
                         "IT016", "IT018", "IT019", "IT024",
                         "IT028", "IT033", "IT035", "IT036"):
            self.assertIn(expected, found)
        self.assertNotIn("IT001", found)


if __name__ == "__main__":
    unittest.main()
