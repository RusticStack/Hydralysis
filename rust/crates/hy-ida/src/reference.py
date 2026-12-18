"""Writes the index `ida action=reference` searches: every public function, class and method of IDAPython (ida_*, idc,
idautils) and of ida-domain, with its signature and documentation, as JSON at HYDRALYSIS_REFERENCE_OUT. idat runs it on an
empty database and it ends IDA."""

import importlib
import inspect
import json
import os
import pkgutil

import ida_pro

DOC = 600


def signature(name, thing):
    try:
        return name + str(inspect.signature(thing))
    except (TypeError, ValueError):
        first = (inspect.getdoc(thing) or "").strip().splitlines()
        return first[0] if first and "(" in first[0] else name


def documentation(thing):
    text = inspect.getdoc(thing) or ""
    return text if len(text) <= DOC else text[:DOC].rsplit(" ", 1)[0] + " ..."


def public(name):
    return not name.startswith("_") and name not in ("thisown", "swig_init", "swig_destroy")


def walk(module_name, module, rows):
    for name, thing in sorted(vars(module).items()):
        if not public(name) or getattr(thing, "__module__", module_name) != module_name:
            continue
        if inspect.isclass(thing):
            rows.append({"module": module_name, "name": name, "kind": "class", "signature": signature(name, thing), "doc": documentation(thing)})
            for member, value in sorted(vars(thing).items()):
                if not public(member):
                    continue
                kind = "property" if isinstance(value, property) else "method" if callable(value) or isinstance(value, (staticmethod, classmethod)) else None
                if kind:
                    target = value.fget if kind == "property" and value.fget else getattr(thing, member, value)
                    rows.append({"module": module_name, "name": name + "." + member, "kind": kind, "signature": signature(member, target), "doc": documentation(target)})
        elif callable(thing):
            rows.append({"module": module_name, "name": name, "kind": "function", "signature": signature(name, thing), "doc": documentation(thing)})


def main():
    rows, names = [], ["idc", "idautils"]
    folder = os.path.join(os.environ.get("IDADIR", ""), "python")
    names += sorted(entry[:-3] for entry in os.listdir(folder) if entry.startswith("ida_") and entry.endswith(".py"))
    try:
        import ida_domain

        names += sorted(info.name for info in pkgutil.walk_packages(ida_domain.__path__, "ida_domain.") if public(info.name.rsplit(".", 1)[-1]))
        version = getattr(ida_domain, "__version__", "")
    except ImportError:
        version = None
    for name in names:
        try:
            walk(name, importlib.import_module(name), rows)
        except Exception:
            continue
    with open(os.environ["HYDRALYSIS_REFERENCE_OUT"], "w", encoding="utf-8") as out:
        json.dump({"ida_domain": version, "entries": rows}, out)


try:
    main()
finally:
    ida_pro.qexit(0)
