# import-traps

Imports look declarative, which is exactly why they hurt.
Somebody named a file `json.py`, and now `import json` loads
their file instead of the standard library for everything run
from that directory, and the error surfaces three modules away
as `AttributeError: module 'json' has no attribute 'dumps'`.
Somebody else wrote `from helpers import *` below a local
`render()` definition, and the star import silently replaced
it. A `sys.path.insert(0, "vendor")` made the same code import
different modules depending on the working directory it was
started from. A defensive `try: import ujson except
ImportError: pass` moved the failure to the first use, as a
`NameError` with no trace of the real cause; the
`ujson = None` version moved it to an `AttributeError` on
`NoneType`. A relative import in a file with a `__main__`
guard worked under `python -m pkg.tool` and died under
`python pkg/tool.py` with `ImportError: attempted relative
import with no known parent package`. And a `requests.get` at
module level ran on every import, in every test collection
and every worker, whether or not the importer wanted it.
None of this shows up on the machine where it was written.
It shows up on a fresh checkout, in CI, or after somebody
deletes an unrelated import.

The quieter versions are everywhere once you look.
`import pkg.sub` binds `pkg` and sets `sub` as an attribute;
`pkg.other` exists only if some other import loaded it as a
side effect. `from billing import CONFIG` followed by
`CONFIG["currency"] = "EUR"` mutates billing's shared dict
for every importer, because from-import binds the same
object, not a copy. An import inside a class body binds a
class attribute that methods cannot see as a bare name, so
the method raises `NameError`. `importlib.import_module`
with a name built at runtime is invisible to packaging tools
and turns a typo into a call-time `ImportError`.
`importlib.import_module(".legacy")` without `package=`
raises `TypeError` every single time. `reload()` leaves old
references holding old classes while new code gets new ones,
and `isinstance` checks across the seam fail. Editing
`sys.modules` by hand splits one module into two objects
with separate state. A `from __future__` import anywhere but
the top of the file is not a late import, it is a
`SyntaxError`.

import-traps parses Python source with the standard library
`ast` module and flags the shapes that produce those bugs,
explaining in plain English what the import system actually
does with the code and what to use instead: explicit imports
and `__all__`, package-relative imports run with `-m`, a
guarded optional dependency, lazy work behind a function or
a module `__getattr__`, and no `sys.path` surgery. Point it
at files, a directory, or stdin. Standard-library Python
3.9+, no dependencies, and it never imports or executes the
code it scans (it does compile the parsed tree to surface
`__future__`-placement and star-import-scope errors, which
`ast.parse` alone accepts; compiling is not executing).

It is a focused trap-finder, not a type checker, a linter,
or an import resolver. It does not follow imports into
other files, so it cannot know whether `pkg.other` was set
by the package's `__init__`, whether a star-imported module
defines `__all__`, or whether `import utils` is a sibling
file or an installed package that happens to be called
`utils`. It knows names and literal shapes: a file called
`typing.py`, a `requests.get` at module level, a bare
`import config`. The alternative, resolving the whole
environment, would mean importing the code being scanned,
so the heuristic is deliberate and documented rather than
hidden. A star re-export in `__init__.py` with `__all__`, a
literal `importlib.import_module("json")`, a typing import
under `TYPE_CHECKING`, and an optional import with a
fallback implementation are all left alone, because all
four are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/import-traps
import-traps report_service.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/import-traps
cd import-traps
python3 -m import_traps report_service.py
```

## What it looks like

There's a deliberately trap-laden report service in
`examples/`. Checking it (output trimmed) gives:

```console
$ import-traps examples/report_service.py
...
examples/report_service.py:43:1: warning IT005 silent-import-fallback: silent import fallback: if 'ujson' is missing (or fails partway through its own top-level code, which also raises ImportError for its dependencies), this swallows it and the name is simply never bound, so the failure moves to the first use as a NameError with no trace of the real cause. Bind a fallback explicitly ('ujson = None' plus a guard at each use), import a fallback implementation, or let it raise with a helpful message
...
examples/report_service.py:65:9: warning IT009 import-time-side-effect: requests.get runs at import time: importing this module performs I/O, so every importer -- tests collecting, workers starting, tools importing for introspection -- pays for it and can fail on it (network down, file missing, slow disk) before any of their code runs, and import order starts to matter. Move the work behind a function called explicitly, a lazy module __getattr__, or an 'if __name__ == "__main__"' block
...
examples/report_service.py:125:17: warning IT015 submodule-attribute-not-imported: 'billing.taxes' is used, but this file only imports 'billing.invoices': importing a submodule binds the package and sets that one submodule as an attribute; 'billing.taxes' exists only if some other import loaded it as a side effect, so this works until an unrelated import is removed and then raises AttributeError. Import it explicitly: 'import billing.taxes'
...
examples/report_service.py:134:1: error IT011 relative-import-in-script: relative import in a file with an 'if __name__ == "__main__"' guard: run as a script (python path/to/this.py) the module has no parent package and this raises ImportError: attempted relative import with no known parent package; it only works as 'python -m package.module'. Pick one: keep relative imports and run with -m (documenting that), or use absolute imports for a standalone script
...
import-traps: 1 file(s), 2 error(s), 34 warning(s), 9 info
```

## Usage

```bash
import-traps report_service.py            # one file
import-traps a.py b.py                    # several
import-traps src/                         # a directory: *.py, recursively
import-traps - < report_service.py        # stdin
import-traps --json report_service.py     # machine-readable findings
import-traps --format json report_service.py  # same thing
```

Findings print as `file:line:col: severity CODE rule-id:
explanation`, followed by a one-line summary. Rule codes
(`IT001` and friends) are stable, so a CI baseline can key on
them even if a message is reworded later. Exit codes: 0 if
everything is clean (info findings don't count), 1 if any
warning or error trap was found, 2 for usage problems and
unreadable files. That makes it easy to drop into CI or a
pre-commit hook. A file that does not parse is reported as
an `IT001` finding rather than silently skipped, and that
includes a misplaced `from __future__` import and a star
import inside a function, both of which are real
`SyntaxError`s. Directory scans skip `.git`, `__pycache__`,
`venv`/`.venv` and friends. A `# noqa` comment on the import
line suppresses the not-at-top (`IT028`) and unused-import
(`IT029`) findings for that line.

## What it checks

| Code | Rule | Severity | What it catches |
| --- | --- | --- | --- |
| `IT001` | `syntax-error` | error | The file does not parse (including a `from __future__` import that is not at the top, and a star import inside a function), so nothing in it was scanned; reported instead of skipped |
| `IT002` | `star-import` | warning | `from x import *`: imports every public name `x` defines, or, without `__all__` there, every public name it imported itself. Readers cannot tell where a name came from and a new name upstream can shadow a local one. Import explicit names. A star re-export in `__init__.py` with `__all__` is exempt |
| `IT003` | `star-import-in-init-without-all` | warning | `from .core import *` in `__init__.py` with no `__all__`: the package's public API is whatever that module happens to export today. Import explicitly and list exports in `__all__` |
| `IT004` | `sys-path-mutation` | warning | `sys.path.append/insert/extend/...`, `sys.path += [...]`, reassignment (aliases and `from sys import path` included): imports become dependent on run order and working directory, and `insert(0, ...)` can shadow the standard library process-wide. Install the package, set `PYTHONPATH`, or use a `.pth` file |
| `IT005` | `silent-import-fallback` | warning | `try: import x except ImportError: pass`: the name is never bound, so failure moves to first use as `NameError`. Bind a fallback, import a fallback implementation, or raise with a helpful message |
| `IT006` | `optional-import-none-unguarded` | warning | `except ImportError: x = None` followed by an unguarded `x.attr` / `x()` use: `AttributeError`/`TypeError` on `NoneType` wherever the optional dependency is absent. Uses under an `if x is not None` guard, an `x and ...` guard, or after an early-raise `None` check are exempt |
| `IT007` | `dynamic-import-nonliteral` | warning | `__import__(name)` / `importlib.import_module(f"plugins.{kind}")`: invisible to readers, packaging tools and freezers; a bad value is a call-time `ImportError`, and user-derived names are arbitrary code loading. A literal name is exempt; validate genuinely dynamic names against an allowlist |
| `IT008` | `import-in-loop` | warning | Import inside a `for`/`while` body: a `sys.modules` check per iteration, and the name is unbound if the loop never runs. Hoist it above the loop |
| `IT009` | `import-time-side-effect` | warning | Module-level (or class-body) `requests`/`httpx`/`urllib`/`socket`/`subprocess` calls, `open()`, `input()`, `os.system`, `Path.read_text()` and friends, by name: every importer pays for and can fail on that I/O. Move it behind a function, a lazy `__getattr__`, or a `__main__` guard (which is exempt) |
| `IT010` | `stdlib-shadowing-filename` | error | The scanned file itself is called `json.py`, `typing.py`, `random.py` and the like: `import json` can load this file instead of the standard library for the whole process. Rename it. The list is curated, not read from the running Python, so results do not depend on scanner version |
| `IT011` | `relative-import-in-script` | error | A relative import in a file with an `if __name__ == "__main__"` guard: run as a script it has no parent package and raises `ImportError`. Pick `-m` with relative imports or absolute imports for a standalone script. `__main__.py` is exempt |
| `IT012` | `duplicate-import` | warning | The same name imported from the same source twice in one scope: a no-op rebinding, usually a merge leftover. Conditional/fallback imports are exempt |
| `IT013` | `reimport-shadows-earlier-name` | warning | The same name imported again from a different source, or an import shadowing an earlier local function/class/assignment: code above and below the second import means different things by one name. Alias one, or delete the stale one |
| `IT014` | `import-shadows-builtin` | warning | An import binding `list`, `dict`, `type`, `id`, `open` and friends: later builtin calls get the imported object. Alias it to a distinct name |
| `IT015` | `submodule-attribute-not-imported` | warning | `import billing.invoices` then `billing.taxes.compute(...)`: only the imported submodule is guaranteed to be an attribute; the other exists only via somebody else's side-effect import. Import it explicitly. Bare `billing.version` and `os`/`sys` attributes are exempt, by design |
| `IT016` | `from-import-mutable-mutated` | warning | `from billing import CONFIG` then `CONFIG[...] = ...`, `CONFIG.update(...)`, `HANDLERS.append(...)`: from-import binds the same object, so this mutates the defining module's shared state for every importer. Copy first, or import the module |
| `IT017` | `late-import-in-function` | info | Import inside a function: the standard circular-import workaround and a legitimate lazy-loading trick, but it hides a dependency and defers `ImportError` to call time. Keep it with a comment if it breaks a real cycle |
| `IT018` | `reload-usage` | warning | `importlib.reload(x)` / bare `reload(x)`: old references keep old classes, `isinstance` across the seam fails, `from x import y` bindings elsewhere are not updated. Restart the process. A locally defined `reload` function is exempt |
| `IT019` | `star-import-overwrites-earlier-names` | warning | A star import after names are already defined in the file: any overlap silently overwrites the local definition |
| `IT020` | `conditional-import-different-sources` | info | `if`/`else` branches importing the same name from different sources (the `tomllib`/`tomli` shape): every use below is really two code paths, one untested per machine. Wrap the difference and test both sides |
| `IT021` | `relative-absolute-import-inconsistent` | info | The same module imported both relatively (`from . import formatters`) and absolutely (`import formatters`) in one file: the spellings can resolve to two module objects with separate state and class identity |
| `IT022` | `redundant-import-alias` | info | `import pathlib as pathlib` / `from x import y as y` outside `__init__.py`: aliases a name to itself and sends readers hunting for a renaming that is not there |
| `IT023` | `imported-name-shadowed-later` | warning | An assignment, loop variable, `with` target or parameter rebinding an imported name: below that line the name is the local value, not the module. The `except ImportError: x = None` fallback is exempt (that is `IT006`) |
| `IT024` | `broad-except-hides-import-error` | warning | An import guarded by `except Exception`, `except BaseException` or a bare `except:`: also catches every error raised by the module's own top-level code and turns it into a silent fallback. Catch `ImportError`/`ModuleNotFoundError`. Re-raising is exempt |
| `IT025` | `lazy-module-getattr` | info | Module-level `__getattr__` (PEP 562): the right lazy-loading tool, with edges -- invisible to `dir()` without `__dir__`, and star imports do not trigger it for names not in `__all__`. Raise `AttributeError` for unknown names |
| `IT026` | `typing-import-at-runtime` | info | A `typing`/`typing_extensions` import used only in annotations but imported at runtime: move it under `if TYPE_CHECKING:`. Runtime uses (`cast`, `isinstance` checks) are exempt |
| `IT027` | `reexport-without-all` | info | `from .core import render as render` in `__init__.py` without `__all__`: the re-export spelling is right, the public API is still implicit. Add `__all__` |
| `IT028` | `import-not-at-top` | warning | A module-level import after other code: easy to miss, easy to duplicate, and it runs after the code above. Docstrings, `__all__`, `TYPE_CHECKING`/`__main__` blocks and top-level try/except import blocks do not count as code; `# noqa` suppresses |
| `IT029` | `unused-import` | info | An imported name never used in the file: dead imports still run top-level code and mislead readers about dependencies. `__init__.py` re-exports, `__future__`, known side-effect modules (`readline`, `site`, ...) and `# noqa` are exempt |
| `IT030` | `sibling-import-pythonpath-dependent` | info | A bare absolute import of a sibling-sounding name (`utils`, `config`, `helpers`, `models`, ...): only resolves if the script directory, working directory or `PYTHONPATH` cooperates. Use a relative or full package import |
| `IT031` | `empty-init-namespace-package` | info | An empty (or docstring-only) `__init__.py`: its presence makes a regular package, which takes precedence over namespace-package portions of the same name elsewhere on `sys.path`, so adding or deleting it by habit changes what imports resolve to |
| `IT032` | `local-name-shadows-stdlib-module` | warning | An assignment, parameter, loop variable or `with` target named `json`, `random`, `email` and the like: later code expecting the module gets this value. Rename it |
| `IT033` | `import-in-class-body` | warning | An import in a class body binds a class attribute; methods cannot see it as a bare name and raise `NameError`. Move it to module level or use `self.x` |
| `IT034` | `from-import-private-name` | info | `from billing import _internal_cache`: private names can be renamed or removed without a deprecation cycle. Relative (same-package) private imports are exempt |
| `IT035` | `relative-dynamic-import-without-package` | error | `importlib.import_module(".legacy")` with no `package=` argument: raises `TypeError` every time. Pass `package=__package__` or use the absolute path |
| `IT036` | `sys-modules-mutation` | warning | Writing, deleting, popping or clearing `sys.modules` entries by hand: modules split into two objects, or vanish and re-execute while old references live on. Legitimate in test doubles and plugin loaders; reading `sys.modules` is exempt |

## What it is not

It is not an import-graph analyzer, a packaging review, or a
substitute for reading the import system documentation. It
will not tell you whether your package layout is right,
whether a dependency should be optional, whether a circular
import should be broken by moving code instead of deferring
the import, or whether `import os.path` should have been
`pathlib` (a style question with no trap in it, deliberately
not attempted). It finds the places where an import shadows
something, hides a failure, depends on the working
directory, runs heavy work at import time, or binds a name
that is not what later code thinks it is, and explains what
each one costs.

## Limitations

Honest ones, so you know where the edges are:

- Detection is name- and shape-based only. It never imports
  or executes scanned code, has no types and no dataflow,
  and follows no imports into other files. It therefore
  cannot know whether a star-imported module defines
  `__all__` (`IT002` fires either way outside an
  `__init__.py` re-export), whether `billing.taxes` was
  loaded by `billing/__init__.py` (`IT015` is a warning
  worth a look, not a guarantee -- importing
  `json.decoder` really does make `json.encoder` appear as
  a side effect, which is exactly the fragility being
  flagged), or whether `import utils` is a sibling file or
  an installed package (`IT030` leans on the name alone).
- Context heuristics have edges. `IT006` treats any
  enclosing `if`/`while`/ternary test mentioning the name,
  an `x and ...` guard, and any early-raise `None` check
  anywhere in the file as a guard, even if the use is
  technically before it. `IT009` is name-based: a local
  function called `open` or an object called `requests`
  that is not the HTTP library will be flagged at module
  level, and heavy work hidden behind a helper call
  (`settings = load_settings()`) is invisible. `IT026`
  only sees direct annotation uses in this file; a name
  re-exported for other modules' annotations looks unused
  or annotation-only here.
- Some traps are not reliably detectable by shape and are
  not attempted: a genuine circular import between two
  modules (each file looks fine alone; `IT017` only notes
  the workaround), a relative import that goes beyond the
  top-level package (`from ... import x` in a shallow
  package -- the scanner does not know the package depth),
  namespace-package confusion across two distributions
  (only the empty-`__init__.py` half, `IT031`, is visible
  in one file), an optional dependency whose fallback has
  subtly different behavior, and import-time work done by
  a dependency's own top-level code. `IT017`, `IT020`,
  `IT021`, `IT025`, `IT026`, `IT027`, `IT030`, `IT031` and
  `IT034` are heuristics: a deliberate lazy import, a
  tested version branch and a well-kept lazy `__getattr__`
  are all legitimate, and the rules cannot know.
- The standard library filename list (`IT010`, `IT032`) is
  curated rather than exhaustive: it covers the modules
  people actually shadow, so an obscure one (`smtplib.py`
  is not in it) can slip through, and a parameter named
  `email` or `code` will be flagged even where no import
  of that module was ever intended. That is the documented
  trade for results that do not depend on which Python
  version runs the scanner.
- Only `*.py` files are picked up when scanning a
  directory. Notebooks and templates have to be extracted
  first, or piped in through stdin. Stdin has no filename,
  so the filename rule (`IT010`) and the `__init__.py`
  rules cannot fire there.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable `IT` code (take the
next free number; codes are never reused), and a message
that explains the actual behavior -- what a different
working directory, a missing dependency, a deleted import
or a script-style run does with this code -- plus the fix.
Rules that would fire on ordinary explicit imports, guarded
optional dependencies or deliberate lazy loading will be
asked to narrow themselves by name or shape first; keeping
false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

MIT licensed.
