#!/usr/bin/env python3
"""Generate an MMS description from a VMS Tools build model."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


COMPONENT = re.compile(r"^[A-Za-z0-9$_-]{1,39}$")
QUALIFIER = re.compile(
    r"^/INCLUDE_DIRECTORY=\(\[[-.A-Z0-9_$]+\](?:,\[[-.A-Z0-9_$]+\])*\)$|"
    r"^/[A-Za-z0-9$_-]+(?:=(?:[A-Za-z0-9$_-]+|"
    r"\([A-Za-z0-9$_-]+(?:=(?:[A-Za-z0-9$_-]+|\([A-Za-z0-9$_,-]+\)))?"
    r"(?:,[A-Za-z0-9$_-]+(?:=(?:[A-Za-z0-9$_-]+|\([A-Za-z0-9$_,-]+\)))?)*\)))?$"
)


def component(value):
    if not isinstance(value, str) or not COMPONENT.fullmatch(value):
        raise ValueError(f"Invalid ODS-2 name: {value!r}")
    return value.upper()


def source_spec(value, parents=0):
    if not isinstance(value, str) or "\\" in value:
        raise ValueError(f"Invalid input path: {value!r}")
    parts = value.split("/")
    filename = parts.pop()
    if filename.count(".") != 1:
        raise ValueError(f"Invalid input file name: {filename!r}")
    stem, extension = filename.split(".")
    filename = f"{component(stem)}.{component(extension)}"
    directories = [component(part) for part in parts]
    if any(set(part) == {"-"} for part in directories):
        raise ValueError(f"Parent-directory components are not supported: {value}")
    if parents:
        directory = ".".join(["-"] * parents + directories)
        return f"[{directory}]{filename}"
    return f"[.{'.'.join(directories)}]{filename}" if directories else filename


def string_list(value, label):
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() or "\n" in item or "\r" in item
        for item in value
    ):
        raise ValueError(f"{label} must be an array of nonempty single-line strings")
    return value


def check_keys(value, allowed, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    extra = set(value) - set(allowed)
    if extra:
        raise ValueError(f"Unsupported {label} field: {sorted(extra)[0]}")


def parse_model(model):
    check_keys(model, ("version", "targets"), "build model")
    if type(model.get("version")) is not int or model["version"] != 1:
        raise ValueError("Build model version must be 1")
    targets = model.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Build model requires at least one target")
    by_name = {}
    artifacts = set()
    for target in targets:
        check_keys(target, ("name", "type", "outputName", "dependsOn", "remoteRoot", "sources",
                            "includeFiles", "cc", "macro", "link", "tests"), "target")
        name = target.get("name")
        if not isinstance(name, str):
            raise ValueError("Target name must be a string")
        if "outputName" in target and not re.fullmatch(r"[A-Za-z0-9_$]{1,39}(?:\.(?:EXE|OLB))?", str(target["outputName"]), re.I):
            raise ValueError(f"{target.get('name')}: outputName must be a plain VMS file name")
        kind = target.get("type", "executable")
        if not isinstance(kind, str) or kind.lower() not in ("executable", "olb"):
            raise ValueError(f"Unsupported target type for {name}: {kind}")
        kind = kind.lower()
        suffix = ".OLB" if kind == "olb" else ".EXE"
        stem = name[:-4] if name.upper().endswith(suffix) else name
        artifact = component(stem)
        if name.upper() in by_name or artifact in artifacts:
            raise ValueError(f"Duplicate build target: {name}")
        artifacts.add(artifact)
        by_name[name.upper()] = target
        root = target.get("remoteRoot", "")
        if root:
            if not isinstance(root, str) or not re.fullmatch(
                r"\[\.[A-Za-z0-9$_-]+(?:\.[A-Za-z0-9$_-]+)*\]", root
            ):
                raise ValueError(f"Invalid remoteRoot for {name}: {root!r}")
            for part in root[2:-1].split("."):
                component(part)
                if set(part) == {"-"}:
                    raise ValueError("remoteRoot cannot use a parent-directory component")
        elif "remoteRoot" in target:
            raise ValueError(f"Invalid remoteRoot for {name}: {root!r}")
        sources = string_list(target.get("sources"), f"{name}.sources")
        if not sources:
            raise ValueError(f"{name} requires at least one source")
        objects = set()
        for source in sources:
            source_spec(source)
            stem, ext = source.rsplit("/", 1)[-1].rsplit(".", 1)
            if ext.upper() not in ("C", "MAR"):
                raise ValueError(f"Unsupported source type: {source}")
            if stem.upper() in objects:
                raise ValueError(f"Object name collision for {source}")
            objects.add(stem.upper())
        for include in string_list(target.get("includeFiles", []), f"{name}.includeFiles"):
            source_spec(include)
        string_list(target.get("dependsOn", []), f"{name}.dependsOn")
        for section in ("cc", "macro", "link"):
            settings = target.get(section, {})
            check_keys(settings, ("qualifiers", "libraries") if section == "link" else ("qualifiers",),
                       f"{name}.{section}")
            if section == "link" and kind == "olb" and section in target:
                raise ValueError(f"{name}: link settings are not applicable to an object library")
            for library in string_list(settings.get("libraries", []), f"{name}.{section}.libraries"):
                if not re.fullmatch(r"[A-Za-z0-9_$:\[\].\-]+(?:/(?:SHARE|LIBRARY|OPTIONS|INCLUDE=\([A-Za-z0-9_$,]+\)))", library):
                    raise ValueError(f"Unsupported link library: {library}")
            for qualifier in string_list(settings.get("qualifiers", []), f"{name}.{section}.qualifiers"):
                if not QUALIFIER.fullmatch(qualifier):
                    raise ValueError(f"Unsupported qualifier: {qualifier}")
                if section in ("cc", "macro") and re.match(r"/(?:NO)?OBJECT(?:=|$)", qualifier, re.I):
                    raise ValueError(f"{name}: compiler object output is managed by the generator")
                if section == "link" and re.match(r"/(?:NO)?EXE(?:CUTABLE)?(?:=|$)", qualifier, re.I):
                    raise ValueError(f"{name}: linker executable output is managed by the generator")
        tests = target.get("tests", [])
        if not isinstance(tests, list):
            raise ValueError(f"{name}.tests must be an array")
        test_names = set()
        for test in tests:
            check_keys(test, ("name", "command", "expect", "timeoutMs"), f"{name}.test")
            for key in ("name", "command", "expect"):
                string_list([test.get(key)], f"{name}.test.{key}")
            if test["name"].upper() in test_names:
                raise ValueError(f"Duplicate test name: {test['name']}")
            test_names.add(test["name"].upper())
            timeout = test.get("timeoutMs", 30000)
            if type(timeout) is not int or timeout <= 0:
                raise ValueError(f"Invalid timeout for test {test['name']}")

    def order(target):
        result, visited, visiting = [], set(), set()

        def visit(item):
            key = item["name"].upper()
            if key in visiting:
                raise ValueError(f"Cyclic build dependency involving {item['name']}")
            if key in visited:
                return
            visiting.add(key)
            for dep in item.get("dependsOn", []):
                other = by_name.get(dep.upper())
                if other is None:
                    raise ValueError(f"Unknown build dependency {dep!r} for {item['name']}")
                if other.get("type", "executable").lower() != "olb":
                    raise ValueError(f"Dependency {dep} for {item['name']} must be an object library")
                visit(other)
            visiting.remove(key)
            visited.add(key)
            result.append(item)

        visit(target)
        return result

    for target in targets:
        order(target)
    return by_name, order


def escape(value):
    return value.replace("$", "$$")


def artifact(target):
    kind = target.get("type", "executable").lower()
    suffix = ".OLB" if kind == "olb" else ".EXE"
    name = target.get("outputName", target["name"]).upper()    # outputName: the file name when it must differ from the target name (SSH.EXE)
    if not name.endswith(suffix):
        name += suffix
    return target.get("remoteRoot", "").upper() + name


def object_name(target, source):
    stem = source.rsplit("/", 1)[-1].rsplit(".", 1)[0].upper()
    identity = (target["name"].upper() + ":" + source.upper()).encode("utf-8")
    digest = hashlib.sha256(identity).hexdigest()[:12].upper()
    return f"MMS_{stem[:22]}_{digest}.OBJ"


def generate(model, selected, description):
    by_name, order = parse_model(model)
    if selected.lower() == "all":
        targets = model["targets"]
    else:
        target = by_name.get(selected.upper())
        if target is None:
            raise ValueError(f"Unknown target: {selected}")
        targets = order(target)
    rules = []

    def rule(name, deps, actions):
        # Repeated single-colon rules merge dependencies, with only one action block.
        prefix = escape(name) + " : "
        lines = []
        current = prefix
        for dep in dict.fromkeys(deps):
            token = escape(dep)
            if len(prefix + token) > 250:
                raise ValueError(f"MMS dependency line exceeds 251 characters: {name}: {dep}")
            separator = "" if current == prefix else ", "
            if len(current + separator + token) > 250:
                lines.append(current)
                current = prefix + token
            else:
                current += separator + token
        lines.append(current)
        for action in actions:
            line = "\t" + escape(action)
            if len(line) > 251:
                raise ValueError(f"MMS action exceeds 251 characters: {action}")
            lines.append(line)
        rules.extend(lines + [""])

    outputs = [artifact(target) for target in targets]
    rule("ALL", outputs, [])
    for target in targets:
        root = target.get("remoteRoot", "").upper()
        depth = len(root[2:-1].split(".")) if root else 0
        parent = "[" + ".".join(["-"] * depth) + "]" if depth else ""
        objects = []
        for source in target["sources"]:
            obj = object_name(target, source)
            obj_spec = root + obj
            objects.append(obj_spec)
            macro = source.upper().endswith(".MAR")
            command = "MACRO" if macro else "CC"
            qualifiers = "".join(target.get("macro" if macro else "cc", {}).get("qualifiers", []))
            actions = ([f"SET DEFAULT {root}"] if root else [])
            compile_line = f"{command}{qualifiers}/OBJECT={obj} {source_spec(source, depth)}"
            if len(escape(compile_line)) > 240:     # DCL line limit: pass the qualifiers in a symbol
                actions.append(f'MMSQ = "{qualifiers}"')
                compile_line = f"{command}'MMSQ'/OBJECT={obj} {source_spec(source, depth)}"
            actions.append(compile_line)
            if root:
                actions.append(f"SET DEFAULT {parent}")
            deps = [source_spec(source)] + [source_spec(item) for item in target.get("includeFiles", [])]
            rule(obj_spec, deps + [description], actions)
        dependencies = [artifact(dep) for dep in order(target)[:-1]]
        output = artifact(target)
        if target.get("type", "executable").lower() == "olb":
            actions = [f"LIBRARY/CREATE/OBJECT {output}"]
            actions += [f"LIBRARY/REPLACE/OBJECT {output} {obj}" for obj in objects]
        else:
            options = output[:-4] + ".OPT"
            actions = [f"OPEN/WRITE MMSGEN_OPT {options}"]
            actions += [f'WRITE MMSGEN_OPT "{item}"' for item in objects]
            actions += [f'WRITE MMSGEN_OPT "{item}/LIBRARY"' for item in reversed(dependencies)]
            libraries = target.get("link", {}).get("libraries", [])
            actions += [f'WRITE MMSGEN_OPT "{item}"' for item in libraries if not item.upper().endswith("/OPTIONS")]
            # an options file cannot nest another; the LINK command line takes several, each /OPTIONS
            extra = "".join(f",{item}" for item in libraries if item.upper().endswith("/OPTIONS"))
            actions += ["CLOSE MMSGEN_OPT",
                        f"LINK{''.join(target.get('link', {}).get('qualifiers', []))}/EXE={output} {options}/OPTIONS{extra}"]
        rule(output, objects + dependencies + [description], actions)
    return "! Generated by mmsgen.py from vms.build.json\n\n" + "\n".join(rules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="vms/vms.build.json", help="Path to the build model")
    parser.add_argument("--target", default="all", help="Target name (default: all)")
    args = parser.parse_args()
    try:
        model = json.loads(Path(args.model).read_text(encoding="utf-8"))
        selected = args.target
        name = component(selected.rsplit(".", 1)[0] if selected.upper().endswith((".EXE", ".OLB")) else selected)
        output = Path(f"{name.lower()}.mms")
        content = generate(model, selected, output.name.upper())
        output.write_text(content, encoding="utf-8")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
