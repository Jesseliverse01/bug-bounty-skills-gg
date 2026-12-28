"""Check static release metadata without importing the project."""
import argparse
import re
import sys

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 floor, tomli from requirements
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None
from pathlib import Path

try:
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    from packaging.utils import InvalidName, canonicalize_name
except ModuleNotFoundError:  # bare CI matrix job, no deps installed
    class InvalidSpecifier(Exception):
        pass

    class InvalidName(Exception):
        pass

    def canonicalize_name(value, validate=False):
        if validate and not re.fullmatch(
            r"[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]", value
        ):
            raise InvalidName(value)
        return re.sub(r"[-_.]+", "-", value).lower()

    def SpecifierSet(value):
        plain = r"(===|<=|>=|<|>|~=)\s*[A-Za-z0-9][A-Za-z0-9.+!_-]*"
        star = r"(==|!=)\s*[A-Za-z0-9][A-Za-z0-9.*+!_-]*"
        clause = f"({plain}|{star})"
        if not re.fullmatch(clause + r"(\s*,\s*" + clause + r")*", value.strip()):
            raise InvalidSpecifier(value)
        return value


def validate(doc, tag=None):
    project = doc.get("project")
    if not isinstance(project, dict):
        return ["Missing or invalid [project] table."]
    errors = []
    for field in ("name", "version", "requires-python"):
        value = project.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"Set project.{field} to a nonempty string.")
            continue
        if field == "name":
            try:
                canonicalize_name(value, validate=True)
                if value != value.strip():
                    errors.append("Remove whitespace around project.name.")
            except InvalidName:
                errors.append("Invalid distribution name in project.name.")
        elif field == "requires-python":
            try:
                SpecifierSet(value)
            except InvalidSpecifier:
                errors.append("Invalid project.requires-python. Example: >=3.10")
        else:
            if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
                errors.append("Use X.Y.Z for stable releases.")
            if tag is not None and tag.removeprefix("v") != value:
                errors.append(f"Tag {tag!r} does not match version {value!r}.")
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or not all(isinstance(k, str) for k in dynamic):
        errors.append("project.dynamic must be an array of strings.")
    elif set(dynamic).intersection(("name", "version", "requires-python")):
        errors.append("Declare name, version and requires-python statically.")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, default=Path("pyproject.toml"))
    parser.add_argument("--tag")
    args = parser.parse_args()
    if tomllib is None:
        print("Python 3.10 needs tomli: pip install -r release-qa/requirements.txt",
              file=sys.stderr)
        return 2
    try:
        with args.file.open("rb") as source:
            doc = tomllib.load(source)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    problems = validate(doc, args.tag)
    for item in problems:
        print(item, file=sys.stderr)
    if problems:
        return 1
    p = doc["project"]
    print(f"OK {p['name']} {p['version']} | Python {p['requires-python']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
