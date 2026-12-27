"""Scan Python for import mistakes that run fine and bite later.

Imports look declarative, which is exactly why they hurt. A file
called ``json.py`` shadows the standard library for everything
that runs from that directory, and the error surfaces three
modules away as ``AttributeError: module 'json' has no attribute
'dumps'``. ``from helpers import *`` silently overwrites a name
defined twenty lines earlier. ``sys.path.insert(0, ...)`` makes
the same code import different modules depending on the working
directory. A ``try: import ujson except ImportError: ujson =
None`` looks defensive until the first unguarded ``ujson.dumps``
on a machine without ujson. A relative import in a file with a
``__main__`` guard works under ``python -m pkg.tool`` and dies
with ``ImportError: attempted relative import with no known
parent package`` under ``python pkg/tool.py``. Heavy work at
module level -- an HTTP request, a file read, a socket -- runs
on every import, in every test collection and every worker,
whether or not the importer wanted it.

import-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what the import system actually
does with the code and what to use instead: explicit imports
and ``__all__``, package-relative imports run with ``-m``, a
guarded optional dependency, lazy work behind a function or a
module ``__getattr__``, and no ``sys.path`` surgery. It never
imports or executes the code it scans. Standard library only,
Python 3.9+.

Detection is name- and shape-based. It knows that a file called
``typing.py`` shadows the standard library, that
``requests.get`` at module level is network work at import
time, and that ``import utils`` probably depends on the script
directory or ``PYTHONPATH``. It does not resolve imports into
other files, so it cannot know whether ``pkg.other`` exists as
an attribute some other module set, or whether a star-imported
module defines ``__all__``. That trade is deliberate and
documented in the README: the alternative, resolving the whole
environment, would mean importing the code being scanned.
"""

import argparse
import ast
import json
import os
import sys
from typing import NamedTuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Stable rule codes. The slug is the human-readable name; the code
# never changes once shipped, so CI baselines can key on it.
RULES = {
    "IT001": "syntax-error",
    "IT002": "star-import",
    "IT003": "star-import-in-init-without-all",
    "IT004": "sys-path-mutation",
    "IT005": "silent-import-fallback",
    "IT006": "optional-import-none-unguarded",
    "IT007": "dynamic-import-nonliteral",
    "IT008": "import-in-loop",
    "IT009": "import-time-side-effect",
    "IT010": "stdlib-shadowing-filename",
    "IT011": "relative-import-in-script",
    "IT012": "duplicate-import",
    "IT013": "reimport-shadows-earlier-name",
    "IT014": "import-shadows-builtin",
    "IT015": "submodule-attribute-not-imported",
    "IT016": "from-import-mutable-mutated",
    "IT017": "late-import-in-function",
    "IT018": "reload-usage",
    "IT019": "star-import-overwrites-earlier-names",
    "IT020": "conditional-import-different-sources",
    "IT021": "relative-absolute-import-inconsistent",
    "IT022": "redundant-import-alias",
    "IT023": "imported-name-shadowed-later",
    "IT024": "broad-except-hides-import-error",
    "IT025": "lazy-module-getattr",
    "IT026": "typing-import-at-runtime",
    "IT027": "reexport-without-all",
    "IT028": "import-not-at-top",
    "IT029": "unused-import",
    "IT030": "sibling-import-pythonpath-dependent",
    "IT031": "empty-init-namespace-package",
    "IT032": "local-name-shadows-stdlib-module",
    "IT033": "import-in-class-body",
    "IT034": "from-import-private-name",
    "IT035": "relative-dynamic-import-without-package",
    "IT036": "sys-modules-mutation",
}


class Finding(NamedTuple):
    file: str
    line: int
    col: int
    severity: str  # "error", "warning" or "info"
    code: str       # stable code, e.g. "IT002"
    rule: str       # slug, e.g. "star-import"
    message: str

    def __str__(self):
        return "%s:%d:%d: %s %s %s: %s" % (
            self.file, self.line, self.col, self.severity,
            self.code, self.rule, self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "col": self.col, "severity": self.severity,
                "code": self.code, "rule": self.rule,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Detection is name- and shape-based only:
# the tool has no types and follows no imports into other files,
# so it leans on the names import code conventionally uses.
# ------------------------------------------------------------------

# Filenames that shadow a standard library module for anything
# run from (or importing through) that directory. Curated rather
# than read from sys.stdlib_module_names so results do not depend
# on the Python version running the scanner.
STDLIB_FILENAMES = {
    "abc", "antigravity", "argparse", "array", "ast", "asyncio",
    "base64", "bisect", "bz2", "calendar", "cgi", "code",
    "collections", "concurrent", "configparser", "contextlib",
    "copy", "csv", "ctypes", "dataclasses", "datetime", "decimal",
    "difflib", "email", "enum", "fnmatch", "fractions",
    "functools", "gc", "gettext", "glob", "gzip", "hashlib",
    "heapq", "hmac", "html", "http", "importlib", "inspect",
    "io", "itertools", "json", "keyword", "linecache", "locale",
    "logging", "lzma", "math", "mmap", "multiprocessing",
    "numbers", "operator", "os", "pathlib", "pickle", "pkgutil",
    "platform", "pprint", "queue", "random", "re", "reprlib",
    "secrets", "select", "shlex", "shutil", "signal", "site",
    "socket", "ssl", "statistics", "string", "struct",
    "subprocess", "sys", "tarfile", "tempfile", "textwrap",
    "this", "threading", "time", "token", "traceback", "types",
    "typing", "unicodedata", "unittest", "urllib", "uuid",
    "warnings", "weakref", "xml", "zipfile", "zlib",
}
BUILTIN_NAMES = {
    "abs", "all", "any", "bin", "bool", "bytearray", "bytes",
    "callable", "chr", "classmethod", "compile", "complex",
    "dict", "dir", "divmod", "enumerate", "eval", "exec",
    "filter", "float", "format", "frozenset", "getattr",
    "globals", "hasattr", "hash", "help", "hex", "id", "input",
    "int", "isinstance", "iter", "len", "list", "locals", "map",
    "max", "memoryview", "min", "next", "object", "oct", "open",
    "ord", "pow", "print", "property", "range", "repr",
    "reversed", "round", "set", "setattr", "slice", "sorted",
    "staticmethod", "str", "sum", "super", "tuple", "type",
    "vars", "zip", "Exception", "ValueError", "TypeError",
    "KeyError", "IndexError", "RuntimeError", "ImportError",
    "ModuleNotFoundError", "AttributeError", "NameError",
    "OSError", "IOError", "FileNotFoundError", "StopIteration",
    "NotImplementedError", "ArithmeticError", "LookupError",
    "AssertionError", "PermissionError", "TimeoutError",
}
# Bare absolute imports with these names usually mean "the file
# next to this one", which only resolves when the script
# directory or PYTHONPATH cooperates.
SIBLING_NAMES = {
    "utils", "util", "helpers", "helper", "config", "settings",
    "common", "constants", "shared", "models", "views",
    "services", "database", "db", "routes", "handlers",
    "schemas", "core", "app", "main",
}
# Imports that are commonly done purely for their side effect,
# so "unused" would be a false accusation.
SIDE_EFFECT_MODULES = {
    "antigravity", "readline", "rlcompleter", "site",
    "sitecustomize", "usercustomize",
}
MUTATING_METHODS = {
    "append", "extend", "insert", "pop", "clear", "update",
    "add", "remove", "discard", "popitem", "sort", "reverse",
    "setdefault",
}
# Roots whose calls at module level mean I/O at import time.
IMPORT_TIME_ROOTS = {"requests", "httpx", "urllib", "socket",
                     "subprocess"}
IMPORT_TIME_CALLS = {"open", "input", "urlopen"}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache",
             ".eggs", "dist", "build"}


def _dotted(node):
    """Dotted path of a Name/Attribute chain, else None."""
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _call_name(node):
    func = node.func if isinstance(node, ast.Call) else node
    return _dotted(func)


def _short_name(node):
    name = _call_name(node)
    if name:
        return name.rsplit(".", 1)[-1]
    func = node.func if isinstance(node, ast.Call) else node
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _target_names(node):
    """Plain names bound by an assignment/for/with target."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out = []
        for elt in node.elts:
            out.extend(_target_names(elt))
        return out
    if isinstance(node, ast.Starred):
        return _target_names(node.value)
    return []


class _Import(object):
    """One alias of one import statement, with its context."""

    def __init__(self, node, alias, bound, source, level):
        self.node = node        # Import or ImportFrom
        self.alias = alias      # ast.alias
        self.bound = bound      # name bound in this scope
        self.source = source    # dotted source, e.g. "os.path"
        self.level = level      # relative level, 0 = absolute


class _Scanner(object):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.lines = text.splitlines()
        self.findings = []
        self.parents = {}
        base = os.path.basename(filename or "")
        self.basename = base
        self.stem = base[:-3] if base.endswith(".py") else base
        self.is_init = base == "__init__.py"
        self.has_all = False
        self.has_main_guard = False
        self.imports = []       # list of _Import
        self.used_names = set()
        self.string_names = set()

    def add(self, node, severity, rule_code, message):
        line = getattr(node, "lineno", 1) or 1
        col = (getattr(node, "col_offset", 0) or 0) + 1
        self.findings.append(Finding(
            self.filename, line, col, severity, rule_code,
            RULES[rule_code], message))

    def _has_noqa(self, node):
        line = getattr(node, "lineno", 0) or 0
        if 1 <= line <= len(self.lines):
            return "noqa" in self.lines[line - 1]
        return False

    # ----------------------------------------------------------
    def run(self):
        try:
            tree = ast.parse(self.text, filename=self.filename)
            # ast.parse alone accepts a misplaced __future__
            # import and a star import inside a function;
            # compiling the tree (never executing it) surfaces
            # those as the SyntaxErrors they really are.
            compile(tree, self.filename, "exec")
        except SyntaxError as exc:
            line = exc.lineno or 1
            col = exc.offset or 1
            msg = exc.msg or "syntax error"
            if "__future__" in msg or "future" in msg:
                detail = (
                    "this file does not parse (%s), so nothing "
                    "in it was scanned. A __future__ import is "
                    "only legal at the very top of the file, "
                    "after the docstring, comments and blank "
                    "lines and before any other code or import; "
                    "anywhere else it is a SyntaxError, not a "
                    "late import. Move it to the top (or delete "
                    "it) and run import-traps again" % msg)
            elif "import *" in msg or "star" in msg:
                detail = (
                    "this file does not parse (%s), so nothing "
                    "in it was scanned. Star imports are only "
                    "allowed at module level, never inside a "
                    "function or class. Import the names "
                    "explicitly and run import-traps again"
                    % msg)
            else:
                detail = (
                    "this file does not parse (%s), so nothing "
                    "in it was scanned; fix the syntax error "
                    "and run import-traps again" % msg)
            self.findings.append(Finding(
                self.filename, line, col, "error", "IT001",
                RULES["IT001"], detail))
            return self.findings
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        self.tree = tree
        self._precollect(tree)
        self._check_filename()
        self._check_imports(tree)
        self._check_calls(tree)
        self._check_assignments(tree)
        self._check_try_blocks(tree)
        self._check_module_shape(tree)
        self.findings.sort(key=lambda f: (f.line, f.col, f.code))
        return self.findings

    # ----------------------------------------------------------
    # Context helpers
    # ----------------------------------------------------------
    def _ancestors(self, node):
        cur = self.parents.get(node)
        while cur is not None:
            yield cur
            cur = self.parents.get(cur)

    def _enclosing(self, node, kinds):
        for cur in self._ancestors(node):
            if isinstance(cur, kinds):
                return cur
        return None

    def _in_function(self, node):
        return self._enclosing(
            node, (ast.FunctionDef, ast.AsyncFunctionDef,
                   ast.Lambda)) is not None

    def _nearest_scope(self, node):
        for cur in self._ancestors(node):
            if isinstance(cur, (ast.FunctionDef,
                                ast.AsyncFunctionDef)):
                return "function"
            if isinstance(cur, ast.ClassDef):
                return "class"
            if isinstance(cur, ast.Module):
                return "module"
        return "module"

    def _is_type_checking_guard(self, node):
        if not isinstance(node, ast.If):
            return False
        test = node.test
        if isinstance(test, ast.Name):
            return test.id == "TYPE_CHECKING"
        if isinstance(test, ast.Attribute):
            return test.attr == "TYPE_CHECKING"
        return False

    def _is_main_guard(self, node):
        if not isinstance(node, ast.If):
            return False
        text = ast.dump(node.test)
        return "__name__" in text and "__main__" in text

    def _guarded_by(self, node, predicate):
        """True if node sits in the body of an If matching
        predicate (not in its else branch)."""
        cur = node
        for parent in self._ancestors(node):
            if isinstance(parent, ast.If) and predicate(parent):
                if any(cur is stmt or self._contains(stmt, cur)
                       for stmt in parent.body):
                    return True
            cur = parent
        return False

    def _contains(self, ancestor, node):
        cur = node
        while cur is not None:
            if cur is ancestor:
                return True
            cur = self.parents.get(cur)
        return False

    def _in_conditional(self, node):
        """Inside a module/function-level if/try (a deliberate
        conditional or fallback import), as opposed to plain
        sequential code."""
        for cur in self._ancestors(node):
            if isinstance(cur, (ast.FunctionDef,
                                ast.AsyncFunctionDef,
                                ast.ClassDef, ast.Module)):
                return False
            if isinstance(cur, (ast.If, ast.Try)):
                return True
        return False

    # ----------------------------------------------------------
    def _precollect(self, tree):
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "__all__"
                    for t in node.targets):
                self.has_all = True
            if isinstance(node, ast.AnnAssign) and \
                    isinstance(node.target, ast.Name) and \
                    node.target.id == "__all__":
                self.has_all = True
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and \
                    self._is_main_guard(node):
                self.has_main_guard = True
            elif isinstance(node, ast.Name) and \
                    isinstance(node.ctx, ast.Load):
                self.used_names.add(node.id)
            elif isinstance(node, ast.Constant) and \
                    isinstance(node.value, str):
                self.string_names.add(node.value)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or \
                        alias.name.split(".")[0]
                    self.imports.append(_Import(
                        node, alias, bound, alias.name, 0))
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    source = node.module or ""
                    full = (source + "." + alias.name) \
                        if source else alias.name
                    self.imports.append(_Import(
                        node, alias, bound, full,
                        node.level or 0))

    def _check_filename(self):
        if self.stem in STDLIB_FILENAMES and \
                self.basename not in ("__init__.py",
                                      "__main__.py") and \
                self.filename != "<stdin>":
            self.add(
                self.tree, "error", "IT010",
                "this file is called '%s', which shadows the "
                "standard library module '%s': Python puts the "
                "script's directory (and '' / the working "
                "directory) early on sys.path, so 'import %s' "
                "anywhere in the process -- including inside "
                "other libraries -- can load this file instead "
                "of the standard library, and the failure "
                "surfaces far away as a missing attribute or a "
                "circular import. Rename the file (for example "
                "'%s_utils.py' or a project-specific name) and "
                "delete the stale __pycache__ entry"
                % (self.basename, self.stem, self.stem,
                   self.stem))

    # ----------------------------------------------------------
    # Per-import rules
    # ----------------------------------------------------------
    def _check_imports(self, tree):
        self._check_star_and_aliases()
        self._check_duplicates_and_shadowing(tree)
        self._check_import_positions(tree)
        self._check_unused()
        self._check_submodule_attributes(tree)
        self._check_from_import_mutation(tree)
        self._check_conditional_and_consistency(tree)
        self._check_typing_imports(tree)

    def _check_star_and_aliases(self):
        # Module-level names defined before each star import, in
        # source order, for IT019.
        defined = []  # (lineno, name)
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                if self._nearest_scope(node) == "module":
                    defined.append((node.lineno, node.name))
            elif isinstance(node, ast.Assign) and \
                    self._nearest_scope(node) == "module":
                for target in node.targets:
                    for name in _target_names(target):
                        defined.append((node.lineno, name))
        for imp in self.imports:
            node, alias = imp.node, imp.alias
            scope = self._nearest_scope(node)
            in_loop = self._enclosing(
                node, (ast.For, ast.AsyncFor, ast.While)) \
                is not None and not self._in_function_between(
                    node, (ast.For, ast.AsyncFor, ast.While))
            if in_loop:
                self.add(
                    node, "warning", "IT008",
                    "import inside a loop: the import system "
                    "checks sys.modules on every iteration, so "
                    "this is wasted work at best, and at worst "
                    "the name is only bound if the loop body "
                    "runs at all -- code after the loop then "
                    "fails with NameError on the empty case. "
                    "Move the import above the loop (or to the "
                    "top of the file); if the point is laziness, "
                    "import once before the loop starts")
            if scope == "class":
                self.add(
                    node, "warning", "IT033",
                    "import inside a class body binds '%s' as a "
                    "class attribute, not as a name methods can "
                    "see: a method that uses bare '%s' raises "
                    "NameError, because class scope is not an "
                    "enclosing scope for methods. Move the "
                    "import to module level, or refer to it as "
                    "self.%s / ClassName.%s everywhere"
                    % (imp.bound, imp.bound, imp.bound,
                       imp.bound))
            elif scope == "function":
                if not self._guarded_by(
                        node, self._is_type_checking_guard):
                    self.add(
                        node, "info", "IT017",
                        "import inside a function ('%s'): this "
                        "is the standard workaround for a "
                        "circular import and a legitimate lazy-"
                        "loading trick, but it also hides a "
                        "dependency from readers, tools and "
                        "packaging, defers an ImportError to "
                        "call time, and pays a sys.modules "
                        "lookup on every call. Keep it if it "
                        "breaks a real cycle or defers a heavy "
                        "optional dependency, and say so in a "
                        "comment; otherwise move it to the top"
                        % imp.source)
            if alias.name == "*":
                self._check_star(imp, defined)
                continue
            # IT014: bound name shadows a builtin.
            if imp.bound in BUILTIN_NAMES:
                self.add(
                    node, "warning", "IT014",
                    "import binds the name '%s', shadowing the "
                    "builtin %s() for the rest of this scope: "
                    "later code that calls %s(...) expecting "
                    "the builtin gets the imported object "
                    "instead, and the error points at the call "
                    "site, not the import. Alias it to a "
                    "distinct name (for example '%s_' or a "
                    "descriptive name)"
                    % (imp.bound, imp.bound, imp.bound,
                       imp.bound))
            # IT022 / IT027: redundant alias, or re-export.
            last = alias.name.rsplit(".", 1)[-1]
            if alias.asname is not None and \
                    alias.asname == last:
                if self.is_init and scope == "module":
                    if not self.has_all:
                        self.add(
                            node, "info", "IT027",
                            "'%s as %s' in __init__.py is the "
                            "re-export spelling type checkers "
                            "recognize, but without __all__ "
                            "there is no explicit public API: "
                            "'from package import *' exports "
                            "every public name that happens to "
                            "be imported here, including ones "
                            "added later by accident. Add "
                            "__all__ listing the intended "
                            "exports" % (alias.name, alias.asname))
                elif scope == "module":
                    self.add(
                        node, "info", "IT022",
                        "'%s as %s' aliases a name to itself: "
                        "it does nothing outside __init__.py "
                        "re-exports, and it makes readers hunt "
                        "for a renaming that is not there. Drop "
                        "the 'as %s'" % (alias.name,
                                          alias.asname,
                                          alias.asname))
            # IT034: importing another module's private name.
            if isinstance(node, ast.ImportFrom) and \
                    imp.level == 0 and \
                    alias.name.startswith("_") and \
                    not alias.name.startswith("__") and \
                    (node.module or "") != "__future__":
                self.add(
                    node, "info", "IT034",
                    "from-import of the private name '%s' from "
                    "'%s': a leading underscore is the author's "
                    "signal that this is not public API, so it "
                    "can be renamed or removed in any release "
                    "without a deprecation cycle, and your "
                    "import breaks at upgrade time. Use the "
                    "public equivalent, or vendor the small "
                    "piece you need" % (alias.name,
                                        node.module or ""))
            # IT011: relative import in a script-shaped file.
            if imp.level > 0 and self.has_main_guard and \
                    self.basename != "__main__.py" and \
                    scope == "module":
                self.add(
                    node, "error", "IT011",
                    "relative import in a file with an "
                    "'if __name__ == \"__main__\"' guard: run as "
                    "a script (python path/to/this.py) the "
                    "module has no parent package and this "
                    "raises ImportError: attempted relative "
                    "import with no known parent package; it "
                    "only works as 'python -m package.module'. "
                    "Pick one: keep relative imports and run "
                    "with -m (documenting that), or use "
                    "absolute imports for a standalone script")
            # IT030: bare sibling-sounding absolute import.
            top = imp.source.split(".")[0]
            if imp.level == 0 and scope == "module" and \
                    top in SIBLING_NAMES and \
                    top not in STDLIB_FILENAMES:
                self.add(
                    node, "info", "IT030",
                    "absolute import of '%s' reads like a "
                    "sibling file: it only resolves if the "
                    "script's directory, the working directory "
                    "or PYTHONPATH happens to contain it, so "
                    "the same code works from one directory "
                    "and raises ModuleNotFoundError (or imports "
                    "someone else's '%s') from another. Inside "
                    "a package use a relative import ('from . "
                    "import %s') or the full package path; for "
                    "a script, install the project or document "
                    "the required working directory"
                    % (top, top, top))

    def _in_function_between(self, node, kinds):
        """True if a function boundary sits between node and
        the nearest ancestor of kinds (so the loop is outside
        the function the import is in)."""
        for cur in self._ancestors(node):
            if isinstance(cur, kinds):
                return False
            if isinstance(cur, (ast.FunctionDef,
                                ast.AsyncFunctionDef)):
                return True
        return False

    def _check_star(self, imp, defined):
        node = imp.node
        module = getattr(node, "module", "") or ""
        if self.is_init and self._nearest_scope(node) == "module":
            if not self.has_all:
                self.add(
                    node, "warning", "IT003",
                    "'from %s import *' in __init__.py without "
                    "__all__: the package's public API becomes "
                    "whatever public names that module happens "
                    "to define or import today, so adding an "
                    "import over there silently changes what "
                    "'from package import *' (and tab "
                    "completion, and docs) expose here. Import "
                    "the names explicitly and list them in "
                    "__all__" % (module or "."))
            # With __all__, a star re-export in __init__ is a
            # deliberate, bounded choice: no IT002.
        else:
            self.add(
                node, "warning", "IT002",
                "'from %s import *' imports every public name "
                "that module defines -- or, if it has no "
                "__all__, every public name it happens to "
                "have imported itself: readers and tools "
                "cannot tell where a name came from, a new "
                "name upstream can shadow a local one without "
                "any change in this file, and unused-name "
                "checks go blind. Import the names you use "
                "explicitly" % (module or "."))
        earlier = sorted({name for line, name in defined
                          if line < node.lineno
                          and not name.startswith("_")})
        if earlier and self._nearest_scope(node) == "module":
            shown = ", ".join(earlier[:4])
            if len(earlier) > 4:
                shown += ", ..."
            self.add(
                node, "warning", "IT019",
                "star import after %s already defined in this "
                "file: any of those names that the star-"
                "imported module also exports is silently "
                "overwritten by the import, so the definition "
                "above becomes dead code and calls below go "
                "to the imported version. Move the star "
                "import above the definitions, or (better) "
                "import explicit names" % shown)

    def _check_duplicates_and_shadowing(self, tree):
        # Module-level definitions (def/class/assign) by name,
        # for "import overwrites an earlier definition".
        definitions = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                definitions.setdefault(node.name, node)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    for name in _target_names(target):
                        definitions.setdefault(name, node)
        seen = {}  # (scope id, bound) -> first _Import
        for imp in self.imports:
            if imp.alias.name == "*":
                continue
            node = imp.node
            if self._guarded_by(node,
                                self._is_type_checking_guard):
                continue
            scope_node = self._enclosing(
                node, (ast.FunctionDef, ast.AsyncFunctionDef,
                       ast.ClassDef))
            key = (id(scope_node) if scope_node else 0,
                   imp.bound)
            conditional = self._in_conditional(node)
            first = seen.get(key)
            if first is not None and not conditional and \
                    not self._in_conditional(first.node):
                if first.source == imp.source and \
                        first.level == imp.level:
                    self.add(
                        node, "warning", "IT012",
                        "'%s' is imported twice (first at line "
                        "%d): the second import is a no-op "
                        "rebinding of the same name, which "
                        "usually means a merge left both behind "
                        "and one of them is not the import the "
                        "author thinks is in effect. Delete "
                        "the duplicate"
                        % (imp.bound, first.node.lineno))
                else:
                    self.add(
                        node, "warning", "IT013",
                        "'%s' is imported again from '%s', "
                        "shadowing the earlier import from "
                        "'%s' at line %d: everything below "
                        "uses the second one, everything above "
                        "used the first, and the file reads as "
                        "if there were one '%s'. Rename one "
                        "with 'as', or delete the stale import"
                        % (imp.bound, imp.source, first.source,
                           first.node.lineno, imp.bound))
            elif first is None:
                seen[key] = imp
            # Import overwriting an earlier local definition.
            if scope_node is None and not conditional:
                earlier = definitions.get(imp.bound)
                if earlier is not None and \
                        earlier.lineno < node.lineno:
                    self.add(
                        node, "warning", "IT013",
                        "import of '%s' shadows the %s of the "
                        "same name defined at line %d: the "
                        "local definition becomes unreachable "
                        "below this line, with no error. Rename "
                        "one of them (alias the import with "
                        "'as' if the local name is the "
                        "intentional one)"
                        % (imp.bound,
                           "function/class"
                           if isinstance(earlier,
                                         (ast.FunctionDef,
                                          ast.AsyncFunctionDef,
                                          ast.ClassDef))
                           else "assignment",
                           earlier.lineno))

    def _check_import_positions(self, tree):
        seen_code = False
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if seen_code and not self._has_noqa(node):
                    self.add(
                        node, "warning", "IT028",
                        "module-level import after other code: "
                        "imports buried mid-file are easy to "
                        "miss when reading, easy to duplicate, "
                        "and they run after the code above has "
                        "already executed, so a failure here "
                        "leaves a half-initialized module. Move "
                        "it to the top with the other imports; "
                        "if it must stay (for example after a "
                        "sys.path or environment setup), mark "
                        "it '# noqa: E402' with the reason")
                continue
            if isinstance(node, ast.Expr) and \
                    isinstance(node.value, ast.Constant) and \
                    isinstance(node.value.value, str):
                continue  # docstring
            if isinstance(node, ast.Assign) and all(
                    isinstance(t, ast.Name) and
                    t.id in ("__all__", "__version__",
                             "__author__")
                    for t in node.targets):
                continue
            if isinstance(node, ast.If) and \
                    (self._is_type_checking_guard(node) or
                     self._is_main_guard(node)):
                continue
            if isinstance(node, ast.Try) and any(
                    isinstance(sub, (ast.Import, ast.ImportFrom))
                    for sub in ast.walk(node)):
                # A try/except import block at the top is a
                # deliberate optional-import shape, not code
                # that pushes later imports down -- unless real
                # code already ran.
                continue
            seen_code = True

    def _check_unused(self):
        if self.is_init:
            return  # __init__ imports are usually re-exports
        for imp in self.imports:
            if imp.alias.name == "*":
                continue
            node = imp.node
            if isinstance(node, ast.ImportFrom) and \
                    (node.module or "") == "__future__":
                continue
            top = imp.source.split(".")[0]
            if top in SIDE_EFFECT_MODULES:
                continue
            if self._has_noqa(node):
                continue
            if imp.bound in self.used_names or \
                    imp.bound in self.string_names:
                continue
            # `import pkg.sub` where pkg is used via attribute
            # is covered by used_names (pkg is a Load).
            self.add(
                node, "info", "IT029",
                "'%s' is imported but never used in this "
                "file: dead imports still run the module's "
                "top-level code (and can fail, or slow "
                "startup), and they mislead readers about "
                "this file's dependencies. Delete it; if it "
                "is imported for a side effect or for "
                "re-export, say so with a comment or '# noqa'"
                % imp.bound)

    def _check_submodule_attributes(self, tree):
        # import pkg.sub binds pkg; pkg.other only works if
        # other was imported somewhere (by this file, by pkg's
        # __init__, or as a side effect of another import).
        imported_subs = {}   # pkg -> set of submodule names
        for imp in self.imports:
            node = imp.node
            if isinstance(node, ast.Import) and \
                    imp.alias.asname is None and \
                    "." in imp.alias.name:
                pkg, rest = imp.alias.name.split(".", 1)
                imported_subs.setdefault(pkg, set()).add(
                    rest.split(".")[0])
        if not imported_subs:
            return
        reported = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute):
                continue
            if not isinstance(node.value, ast.Name):
                continue
            pkg = node.value.id
            if pkg not in imported_subs:
                continue
            attr = node.attr
            if attr in imported_subs[pkg] or \
                    attr.startswith("_"):
                continue
            if pkg in ("os", "sys"):
                continue  # rich attribute surface, too noisy
            # Only flag attribute-of-attribute / call shapes
            # (pkg.other.func(), pkg.other.CONST): a bare
            # pkg.other is as likely a plain attribute set by
            # the package's __init__.
            parent = self.parents.get(node)
            if not isinstance(parent, ast.Attribute) and not (
                    isinstance(parent, ast.Call)
                    and parent.func is node):
                continue
            if (pkg, attr) in reported:
                continue
            reported.add((pkg, attr))
            subs = ", ".join(sorted(imported_subs[pkg]))
            self.add(
                node, "warning", "IT015",
                "'%s.%s' is used, but this file only imports "
                "'%s.%s': importing a submodule binds the "
                "package and sets that one submodule as an "
                "attribute; '%s.%s' exists only if some other "
                "import loaded it as a side effect, so this "
                "works until an unrelated import is removed "
                "and then raises AttributeError. Import it "
                "explicitly: 'import %s.%s'"
                % (pkg, attr, pkg, subs, pkg, attr, pkg, attr))

    def _check_from_import_mutation(self, tree):
        from_imported = {}
        for imp in self.imports:
            if isinstance(imp.node, ast.ImportFrom) and \
                    imp.alias.name != "*":
                from_imported[imp.bound] = imp
        if not from_imported:
            return
        reported = set()
        for node in ast.walk(tree):
            target_name = None
            how = None
            if isinstance(node, ast.Call) and \
                    isinstance(node.func, ast.Attribute) and \
                    node.func.attr in MUTATING_METHODS and \
                    isinstance(node.func.value, ast.Name) and \
                    node.func.value.id in from_imported:
                target_name = node.func.value.id
                how = ".%s()" % node.func.attr
            elif isinstance(node, (ast.Assign, ast.AugAssign,
                                   ast.Delete)):
                targets = node.targets if isinstance(
                    node, (ast.Assign, ast.Delete)) \
                    else [node.target]
                for target in targets:
                    if isinstance(target, ast.Subscript) and \
                            isinstance(target.value, ast.Name) \
                            and target.value.id in from_imported:
                        target_name = target.value.id
                        how = "item assignment"
            if target_name and target_name not in reported:
                reported.add(target_name)
                imp = from_imported[target_name]
                self.add(
                    node, "warning", "IT016",
                    "'%s' was imported by value ('from %s "
                    "import %s') and is mutated here via %s: "
                    "from-import binds the same object, not a "
                    "copy, so this mutates the defining "
                    "module's shared state for every other "
                    "importer -- and rebinding it there later "
                    "would not be seen here either. Copy it "
                    "first ('%s = dict(%s)' / list(...)), or "
                    "import the module and go through it so "
                    "the sharing is explicit"
                    % (target_name,
                       getattr(imp.node, "module", "") or ".",
                       imp.alias.name, how, target_name,
                       target_name))

    def _check_conditional_and_consistency(self, tree):
        # IT020: if/else importing the same name from
        # different sources.
        for node in ast.walk(tree):
            if not isinstance(node, ast.If) or \
                    self._is_type_checking_guard(node) or \
                    self._is_main_guard(node):
                continue

            def branch_imports(stmts):
                out = {}
                for stmt in stmts:
                    for sub in ast.walk(stmt):
                        if isinstance(sub, (ast.FunctionDef,
                                            ast.AsyncFunctionDef,
                                            ast.ClassDef)):
                            continue
                        if isinstance(sub, ast.Import):
                            for alias in sub.names:
                                bound = alias.asname or \
                                    alias.name.split(".")[0]
                                out[bound] = (alias.name, sub)
                        elif isinstance(sub, ast.ImportFrom):
                            for alias in sub.names:
                                if alias.name == "*":
                                    continue
                                bound = alias.asname or alias.name
                                src = ((sub.module or "") + "." +
                                       alias.name)
                                out[bound] = (src, sub)
                return out

            body = branch_imports(node.body)
            orelse = branch_imports(node.orelse)
            for bound in sorted(set(body) & set(orelse)):
                if body[bound][0] != orelse[bound][0]:
                    self.add(
                        orelse[bound][1], "info", "IT020",
                        "'%s' is imported from '%s' in one "
                        "branch and '%s' in the other: "
                        "conditional imports like this are "
                        "sometimes the only way to straddle "
                        "versions or platforms, but the two "
                        "objects rarely have identical "
                        "behavior, so every use below is "
                        "really two code paths and only one "
                        "gets tested on any given machine. "
                        "Keep the branch as small as possible, "
                        "wrap the difference behind one local "
                        "function, and test both sides"
                        % (bound, body[bound][0],
                           orelse[bound][0]))
        # IT021: same module imported both relatively and
        # absolutely in one file.
        relative_tails = {}
        for imp in self.imports:
            if imp.level > 0:
                node = imp.node
                if isinstance(node, ast.ImportFrom):
                    if node.module:
                        tail = node.module.rsplit(".", 1)[-1]
                        relative_tails.setdefault(
                            tail, imp)
                    else:
                        relative_tails.setdefault(
                            imp.alias.name, imp)
        if not relative_tails:
            return
        reported = set()
        for imp in self.imports:
            if imp.level != 0 or imp.alias.name == "*":
                continue
            node = imp.node
            candidates = []
            if isinstance(node, ast.Import):
                candidates = [imp.alias.name.split(".")[0],
                              imp.alias.name.rsplit(".", 1)[-1]]
            elif isinstance(node, ast.ImportFrom) and \
                    node.module:
                candidates = [node.module.split(".")[0],
                              node.module.rsplit(".", 1)[-1]]
            for cand in candidates:
                if cand in relative_tails and \
                        cand not in reported:
                    reported.add(cand)
                    self.add(
                        node, "info", "IT021",
                        "'%s' is imported both relatively "
                        "('from .%s ...') and absolutely in "
                        "this file: the two spellings can "
                        "resolve to two different module "
                        "objects (for example when the package "
                        "is also on sys.path as a top-level "
                        "directory), giving you two copies of "
                        "module-level state, singletons and "
                        "classes that fail isinstance checks "
                        "against each other. Pick the relative "
                        "spelling inside the package and use "
                        "it everywhere" % (cand, cand))
                    break

    def _check_typing_imports(self, tree):
        # Names used only inside annotations.
        annotation_names = set()
        runtime_names = set()

        def collect(node, in_annotation):
            if isinstance(node, ast.Name) and \
                    isinstance(node.ctx, ast.Load):
                if in_annotation:
                    annotation_names.add(node.id)
                else:
                    runtime_names.add(node.id)
            for child in ast.iter_child_nodes(node):
                child_ann = in_annotation
                if isinstance(node, ast.arg) and \
                        child is node.annotation:
                    child_ann = True
                elif isinstance(node, (ast.FunctionDef,
                                       ast.AsyncFunctionDef)) \
                        and child is node.returns:
                    child_ann = True
                elif isinstance(node, ast.AnnAssign) and \
                        child is node.annotation:
                    child_ann = True
                collect(child, child_ann)

        collect(tree, False)
        # Attribute roots in annotations (typing.List) are
        # Name loads, already collected above.
        for imp in self.imports:
            node = imp.node
            if self._nearest_scope(node) != "module":
                continue
            if self._guarded_by(node,
                                self._is_type_checking_guard):
                continue
            is_typing = False
            if isinstance(node, ast.ImportFrom) and \
                    (node.module or "").split(".")[0] in (
                        "typing", "typing_extensions"):
                is_typing = True
            elif isinstance(node, ast.Import) and \
                    imp.alias.name.split(".")[0] in (
                        "typing", "typing_extensions"):
                is_typing = True
            if not is_typing:
                continue
            if imp.bound in annotation_names and \
                    imp.bound not in runtime_names:
                self.add(
                    node, "info", "IT026",
                    "'%s' from typing is used only in "
                    "annotations, but imported at runtime: "
                    "typing imports are cheap individually and "
                    "add up across a package, and a runtime "
                    "typing import is also what turns an "
                    "annotation-only dependency into a real "
                    "import cycle. Move it under 'if "
                    "TYPE_CHECKING:' (with 'from __future__ "
                    "import annotations' or quoted annotations "
                    "if anything evaluates them at runtime)"
                    % imp.bound)

    # ----------------------------------------------------------
    # Calls: dynamic import, reload, sys.path / sys.modules,
    # import-time side effects
    # ----------------------------------------------------------
    def _sys_aliases(self):
        """Names that refer to sys, and to sys.path/sys.modules
        imported directly."""
        sys_names = {"sys"}
        path_names = set()
        modules_names = set()
        for imp in self.imports:
            node = imp.node
            if isinstance(node, ast.Import) and \
                    imp.alias.name == "sys":
                sys_names.add(imp.bound)
            elif isinstance(node, ast.ImportFrom) and \
                    (node.module or "") == "sys":
                if imp.alias.name == "path":
                    path_names.add(imp.bound)
                elif imp.alias.name == "modules":
                    modules_names.add(imp.bound)
        return sys_names, path_names, modules_names

    def _check_calls(self, tree):
        sys_names, path_names, modules_names = \
            self._sys_aliases()
        locally_defined = {
            node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef))}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                self._check_one_call(
                    node, sys_names, path_names, modules_names,
                    locally_defined)
            elif isinstance(node, (ast.Assign, ast.AugAssign,
                                   ast.Delete)):
                self._check_sys_assignment(
                    node, sys_names, path_names, modules_names)

    def _is_sys_attr(self, node, attr, sys_names, direct_names):
        dotted = _dotted(node)
        if dotted:
            parts = dotted.split(".")
            if len(parts) == 2 and parts[0] in sys_names and \
                    parts[1] == attr:
                return True
            if len(parts) == 1 and parts[0] in direct_names:
                return True
        return False

    def _check_sys_assignment(self, node, sys_names, path_names,
                              modules_names):
        targets = node.targets if isinstance(
            node, (ast.Assign, ast.Delete)) else [node.target]
        for target in targets:
            if self._is_sys_attr(target, "path", sys_names,
                                 path_names):
                self.add(
                    node, "warning", "IT004",
                    "sys.path is reassigned/extended here: "
                    "mutating sys.path makes imports depend on "
                    "the order code ran and the directory it "
                    "ran from, insert(0, ...) can shadow "
                    "standard library and installed modules "
                    "for the whole process, and the change "
                    "leaks into every later import, including "
                    "libraries'. Install the package properly "
                    "(pip install -e .), set PYTHONPATH in the "
                    "environment that launches the process, or "
                    "use a .pth file -- not import-time path "
                    "surgery")
            elif isinstance(target, ast.Subscript) and \
                    self._is_sys_attr(target.value, "modules",
                                      sys_names, modules_names):
                verb = "deleted from" if isinstance(
                    node, ast.Delete) else "written into"
                self.add(
                    node, "warning", "IT036",
                    "an entry is %s sys.modules directly: "
                    "sys.modules is the import system's cache, "
                    "so hand-editing it creates modules that "
                    "were never imported, splits one module "
                    "into two objects with separate state, or "
                    "makes the next import re-execute a module "
                    "other code still holds references to. "
                    "This is legitimate in test doubles and "
                    "plugin loaders; anywhere else, import "
                    "normally and pass the dependency in"
                    % verb)

    def _check_one_call(self, node, sys_names, path_names,
                        modules_names, locally_defined):
        dotted = _call_name(node) or ""
        short = _short_name(node)
        func = node.func

        # IT004: sys.path.append/insert/extend/...
        if isinstance(func, ast.Attribute) and \
                func.attr in ("append", "insert", "extend",
                              "remove", "pop", "clear") and \
                self._is_sys_attr(func.value, "path",
                                  sys_names, path_names):
            self.add(
                node, "warning", "IT004",
                "sys.path.%s() mutates the import search path "
                "at runtime: what 'import x' finds now "
                "depends on the order code ran and the "
                "directory it ran from, insert(0, ...) can "
                "shadow standard library and installed "
                "modules for the whole process, and the "
                "change leaks into every later import, "
                "including libraries'. Install the package "
                "properly (pip install -e .), set PYTHONPATH "
                "in the environment that launches the "
                "process, or use a .pth file -- not "
                "import-time path surgery" % func.attr)
            return
        # IT036: sys.modules.pop/clear/update/setdefault
        if isinstance(func, ast.Attribute) and \
                func.attr in ("pop", "clear", "update",
                              "setdefault") and \
                self._is_sys_attr(func.value, "modules",
                                  sys_names, modules_names):
            self.add(
                node, "warning", "IT036",
                "sys.modules.%s() edits the import system's "
                "cache directly: modules can vanish and be "
                "re-executed on next import while old "
                "references live on, splitting module-level "
                "state and class identity in two. This is "
                "legitimate in test doubles and plugin "
                "loaders; anywhere else, import normally and "
                "pass the dependency in" % func.attr)
            return
        # IT007 / IT035: dynamic imports.
        is_dynamic = short == "__import__" or \
            short == "import_module"
        if is_dynamic and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and \
                    isinstance(arg.value, str):
                if arg.value.startswith("."):
                    has_package = len(node.args) > 1 or any(
                        kw.arg == "package"
                        for kw in node.keywords)
                    if short == "import_module" and \
                            not has_package:
                        self.add(
                            node, "error", "IT035",
                            "importlib.import_module(%r) is a "
                            "relative import with no package= "
                            "argument: it raises TypeError: "
                            "the 'package' argument is required "
                            "to perform a relative import, "
                            "every time. Pass package=__package__ "
                            "(or the containing package's name), "
                            "or use the absolute module path"
                            % arg.value)
                # A literal absolute dynamic import is a
                # deliberate lazy/plugin shape: no finding.
            else:
                self.add(
                    node, "warning", "IT007",
                    "%s() with a non-literal module name: the "
                    "dependency is invisible to readers, "
                    "packaging tools and freezers, a typo or "
                    "bad config value becomes a runtime "
                    "ImportError instead of a startup failure, "
                    "and if any part of the name comes from "
                    "user input it is arbitrary code loading. "
                    "Import statically where you can; where "
                    "the name is genuinely dynamic (plugins), "
                    "validate it against an allowlist and "
                    "handle ImportError at the call site"
                    % (dotted or short))
            return
        # IT018: reload()
        if short == "reload" and (
                dotted.endswith("importlib.reload") or
                dotted == "reload"):
            if dotted == "reload" and \
                    "reload" in locally_defined:
                pass
            else:
                self.add(
                    node, "warning", "IT018",
                    "reload() re-executes a module in place: "
                    "existing references keep the old classes "
                    "and functions, new code gets the new "
                    "ones, isinstance checks across the seam "
                    "fail, module-level state is reset (or, "
                    "for names the new version deleted, "
                    "stale), and 'from x import y' bindings "
                    "elsewhere are not updated. Restart the "
                    "process; reload is a REPL convenience, "
                    "not a deployment mechanism")
                return
        # IT009: heavy work at import time.
        if self._in_function(node):
            return
        if self._guarded_by(node, self._is_main_guard):
            return
        if self._guarded_by(node,
                            self._is_type_checking_guard):
            return
        root = dotted.split(".")[0] if dotted else ""
        is_heavy = False
        what = dotted or short or "call"
        if root in IMPORT_TIME_ROOTS and \
                isinstance(func, ast.Attribute):
            is_heavy = True
        elif short in IMPORT_TIME_CALLS and \
                (dotted == short or
                 root in ("urllib", "io", "os")):
            is_heavy = True
        elif dotted in ("os.system", "os.popen"):
            is_heavy = True
        elif isinstance(func, ast.Attribute) and \
                func.attr in ("read_text", "read_bytes",
                              "write_text", "write_bytes"):
            is_heavy = True
            what = "." + func.attr + "()"
        if is_heavy:
            self.add(
                node, "warning", "IT009",
                "%s runs at import time: importing this "
                "module performs I/O, so every importer -- "
                "tests collecting, workers starting, tools "
                "importing for introspection -- pays for it "
                "and can fail on it (network down, file "
                "missing, slow disk) before any of their "
                "code runs, and import order starts to "
                "matter. Move the work behind a function "
                "called explicitly, a lazy module __getattr__, "
                "or an 'if __name__ == \"__main__\"' block"
                % what)

    # ----------------------------------------------------------
    # Assignments: shadowed imports, stdlib-named locals
    # ----------------------------------------------------------
    def _check_assignments(self, tree):
        imported = {}
        for imp in self.imports:
            if imp.alias.name != "*":
                imported.setdefault(imp.bound, imp)
        reported_shadow = set()
        reported_stdlib = set()
        for node in ast.walk(tree):
            bindings = []  # (name, node, kind)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    for name in _target_names(target):
                        bindings.append((name, node, "assignment"))
            elif isinstance(node, ast.AnnAssign) and \
                    node.value is not None:
                for name in _target_names(node.target):
                    bindings.append((name, node, "assignment"))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                for name in _target_names(node.target):
                    bindings.append((name, node, "loop variable"))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        for name in _target_names(
                                item.optional_vars):
                            bindings.append(
                                (name, node, "with target"))
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef)):
                args = node.args
                params = list(getattr(args, "posonlyargs", [])) \
                    + list(args.args) + list(args.kwonlyargs)
                if args.vararg is not None:
                    params.append(args.vararg)
                if args.kwarg is not None:
                    params.append(args.kwarg)
                for param in params:
                    bindings.append((param.arg, node,
                                     "parameter"))
            for name, bind_node, kind in bindings:
                # IT023: rebinding an imported name. Skip the
                # optional-import fallback shape (except:
                # x = None), which IT006 covers, and skip
                # __all__-style dunders.
                if name in imported and \
                        name not in reported_shadow and \
                        not self._in_except_handler(bind_node):
                    imp = imported[name]
                    # A parameter with the same name as a
                    # module import is shadowing, but only
                    # inside that function; still worth one
                    # note. A module-level assignment after
                    # the import is the sharper trap.
                    if bind_node.lineno > imp.node.lineno:
                        reported_shadow.add(name)
                        self.add(
                            bind_node, "warning", "IT023",
                            "%s '%s' shadows the import of the "
                            "same name from line %d: below here "
                            "'%s' is the local value, not the "
                            "module, so a later '%s.something' "
                            "fails (or worse, quietly does "
                            "something else), and readers cannot "
                            "tell which '%s' a given line means. "
                            "Rename the local, or alias the "
                            "import" % (kind, name,
                                        imp.node.lineno, name,
                                        name, name))
                        continue
                # IT032: a local named like a stdlib module.
                if name in STDLIB_FILENAMES and \
                        name not in imported and \
                        name not in reported_stdlib:
                    reported_stdlib.add(name)
                    self.add(
                        bind_node, "warning", "IT032",
                        "%s named '%s' shadows the standard "
                        "library module of the same name in "
                        "this scope: any later 'import %s' "
                        "here, or code pasted in that expects "
                        "the module, gets this value instead "
                        "and fails with a confusing "
                        "AttributeError. Rename it (for example "
                        "'%s_data' or a domain name)"
                        % (kind, name, name, name))

    def _in_except_handler(self, node):
        return self._enclosing(node, ast.ExceptHandler) \
            is not None

    # ----------------------------------------------------------
    # Try/except import blocks
    # ----------------------------------------------------------
    def _handler_types(self, handler):
        if handler.type is None:
            return None  # bare except
        names = []
        elts = handler.type.elts if isinstance(
            handler.type, ast.Tuple) else [handler.type]
        for elt in elts:
            dotted = _dotted(elt)
            if dotted:
                names.append(dotted.rsplit(".", 1)[-1])
        return names

    def _check_try_blocks(self, tree):
        none_fallbacks = {}  # name -> handler node
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            body_imports = []
            for stmt in node.body:
                for sub in ast.walk(stmt):
                    if isinstance(sub, (ast.Import,
                                        ast.ImportFrom)):
                        body_imports.append(sub)
            if not body_imports:
                continue
            for handler in node.handlers:
                handler_types = self._handler_types(handler)
                body = handler.body
                only_pass = all(
                    isinstance(stmt, ast.Pass) or
                    (isinstance(stmt, ast.Expr) and
                     isinstance(stmt.value, ast.Constant) and
                     stmt.value.value is Ellipsis)
                    for stmt in body)
                reraises = any(isinstance(stmt, ast.Raise)
                               for stmt in body)
                if handler_types is None or any(
                        t in ("Exception", "BaseException")
                        for t in handler_types):
                    if not reraises:
                        caught = "bare 'except:'" \
                            if handler_types is None else \
                            "except %s" % "/".join(handler_types)
                        self.add(
                            handler, "warning", "IT024",
                            "import guarded by %s: that catches "
                            "not just 'module not installed' but "
                            "every error raised while executing "
                            "the module's top-level code -- a "
                            "typo, a bad config read, a broken "
                            "dependency of the dependency -- and "
                            "turns it into a silent fallback, "
                            "so the real bug resurfaces later "
                            "as missing behavior. Catch "
                            "ImportError (ModuleNotFoundError "
                            "for just the missing-module case), "
                            "and check exc.name if a submodule "
                            "might be the missing piece" % caught)
                    continue
                if not any(t in ("ImportError",
                                 "ModuleNotFoundError")
                           for t in handler_types):
                    continue
                if only_pass:
                    names = []
                    for imp_node in body_imports:
                        for alias in imp_node.names:
                            names.append(
                                alias.asname or
                                alias.name.split(".")[0])
                    self.add(
                        handler, "warning", "IT005",
                        "silent import fallback: if '%s' is "
                        "missing (or fails partway through its "
                        "own top-level code, which also raises "
                        "ImportError for its dependencies), "
                        "this swallows it and the name is "
                        "simply never bound, so the failure "
                        "moves to the first use as a NameError "
                        "with no trace of the real cause. Bind "
                        "a fallback explicitly ('%s = None' "
                        "plus a guard at each use), import a "
                        "fallback implementation, or let it "
                        "raise with a helpful message"
                        % (", ".join(names) or "the module",
                           names[0] if names else "name"))
                for stmt in body:
                    if isinstance(stmt, ast.Assign) and \
                            _is_none(stmt.value):
                        for target in stmt.targets:
                            for name in _target_names(target):
                                none_fallbacks[name] = handler
        self._check_none_fallback_uses(tree, none_fallbacks)

    def _check_none_fallback_uses(self, tree, none_fallbacks):
        if not none_fallbacks:
            return
        # An early `if x is None: raise/return` guard anywhere
        # counts as a deliberate check (documented heuristic).
        early_guards = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.If):
                mentioned = {sub.id for sub in ast.walk(node.test)
                             if isinstance(sub, ast.Name)}
                exits = any(isinstance(sub, (ast.Raise,
                                             ast.Return))
                            for stmt in node.body
                            for sub in ast.walk(stmt))
                if exits:
                    early_guards |= mentioned & \
                        set(none_fallbacks)
        reported = set()
        for node in ast.walk(tree):
            name = None
            if isinstance(node, ast.Attribute) and \
                    isinstance(node.value, ast.Name) and \
                    node.value.id in none_fallbacks:
                name = node.value.id
            elif isinstance(node, ast.Call) and \
                    isinstance(node.func, ast.Name) and \
                    node.func.id in none_fallbacks:
                name = node.func.id
            if not name or name in reported:
                continue
            if name in early_guards:
                continue
            # Guarded if an enclosing if/while/ternary test or
            # a boolean 'and' mentions the name.
            guarded = False
            cur = node
            for parent in self._ancestors(node):
                if isinstance(parent, (ast.If, ast.While,
                                       ast.IfExp)):
                    mentioned = {
                        sub.id for sub in ast.walk(parent.test)
                        if isinstance(sub, ast.Name)}
                    if name in mentioned and \
                            not self._contains(parent.test, node):
                        guarded = True
                        break
                if isinstance(parent, ast.BoolOp) and \
                        isinstance(parent.op, ast.And):
                    mentioned = {
                        sub.id for value in parent.values
                        for sub in ast.walk(value)
                        if isinstance(sub, ast.Name)}
                    if name in mentioned:
                        guarded = True
                        break
                cur = parent
            if guarded:
                continue
            reported.add(name)
            self.add(
                node, "warning", "IT006",
                "'%s' is set to None when its import fails, "
                "but used here without a None check: on any "
                "machine where the optional dependency is "
                "absent (or broken), this raises "
                "AttributeError/TypeError on NoneType, far "
                "from the import that explained why. Guard "
                "the use ('if %s is not None:'), provide a "
                "fallback implementation in the except block, "
                "or make the dependency required"
                % (name, name))

    # ----------------------------------------------------------
    # Module shape: lazy __getattr__, empty __init__
    # ----------------------------------------------------------
    def _check_module_shape(self, tree):
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and \
                    node.name == "__getattr__":
                params = [a.arg for a in node.args.args]
                extra = "" if self.has_all else (
                    " Note there is no __all__, so 'from "
                    "module import *' will not trigger it for "
                    "the lazy names -- star imports only see "
                    "names already in the module namespace "
                    "plus __all__ entries.")
                self.add(
                    node, "info", "IT025",
                    "module-level __getattr__ (PEP 562): names "
                    "are loaded lazily on first attribute "
                    "access, which is the right tool for heavy "
                    "or optional dependencies -- but lazy "
                    "names are invisible to dir(), tab "
                    "completion and some tools unless "
                    "__dir__ is also defined, a typo'd "
                    "attribute raises whatever this function "
                    "raises instead of a plain AttributeError, "
                    "and 'from module import name' only works "
                    "because the import system falls back to "
                    "__getattr__. Raise AttributeError for "
                    "unknown names and keep the lazy set "
                    "listed in __all__.%s" % extra)
        if self.is_init:
            meaningful = []
            for node in tree.body:
                if isinstance(node, ast.Expr) and \
                        isinstance(node.value, ast.Constant) \
                        and isinstance(node.value.value, str):
                    continue
                if isinstance(node, ast.Pass):
                    continue
                meaningful.append(node)
            if not meaningful:
                self.add(
                    tree, "info", "IT031",
                    "this __init__.py is empty: its mere "
                    "presence makes the directory a regular "
                    "package, which takes precedence over "
                    "namespace-package portions of the same "
                    "name elsewhere on sys.path -- so an empty "
                    "__init__.py added by habit can silently "
                    "hide a sibling distribution's half of a "
                    "namespace package, and conversely "
                    "deleting it can change what imports "
                    "resolve to. Keep it if a regular package "
                    "is meant (most projects), delete it only "
                    "if a PEP 420 namespace package is "
                    "deliberate, and do not mix the two styles "
                    "for one name")


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``IT001`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("import-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "import-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="import-traps",
        description="Scan Python for import mistakes that run "
                    "fine and bite later: star imports, "
                    "sys.path surgery, silent ImportError "
                    "fallbacks, dynamic imports with "
                    "non-literal names, imports in loops, "
                    "heavy work at import time, files that "
                    "shadow the standard library, relative "
                    "imports in scripts, duplicate and "
                    "shadowing imports, reload(), and more. "
                    "Exit code: 0 clean (info findings don't "
                    "count), 1 warning or error findings, 2 "
                    "usage problems or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--format", choices=("text", "json"),
                        default=None, help="output format")
    parser.add_argument("--version", action="version",
                        version="import-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")
    as_json = args.json or args.format == "json"

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("import-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if as_json:
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("import-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
