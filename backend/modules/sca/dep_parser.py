from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str
    manifest_path: str


def parse_requirements(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", maxsplit=1)
        deps.append(Dependency(name=name.strip(), version=version.strip(), ecosystem="pip", manifest_path=str(path)))
    return deps


def parse_package_json(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    payload = json.loads(path.read_text(encoding="utf-8"))
    for section in ("dependencies", "devDependencies"):
        section_data = payload.get(section, {})
        if not isinstance(section_data, dict):
            continue
        for name, version in section_data.items():
            if isinstance(version, str):
                deps.append(
                    Dependency(
                        name=name,
                        version=version.lstrip("^~"),
                        ecosystem="npm",
                        manifest_path=str(path),
                    )
                )
    return deps


def parse_gemfile_lock(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s{4}([A-Za-z0-9_\-]+) \(([^)]+)\)", line)
        if match:
            deps.append(
                Dependency(name=match.group(1), version=match.group(2), ecosystem="gem", manifest_path=str(path))
            )
    return deps


def parse_pom_xml(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    root = ET.fromstring(path.read_text(encoding="utf-8"))
    namespace = "{http://maven.apache.org/POM/4.0.0}"
    for dep in root.findall(f".//{namespace}dependency"):
        artifact = dep.findtext(f"{namespace}artifactId")
        version = dep.findtext(f"{namespace}version")
        group = dep.findtext(f"{namespace}groupId")
        if artifact and version:
            package_name = f"{group}:{artifact}" if group else artifact
            deps.append(Dependency(name=package_name, version=version, ecosystem="maven", manifest_path=str(path)))
    return deps


def parse_go_mod(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*([\w./\-]+)\s+v([\w.\-+]+)", line)
        if match:
            deps.append(
                Dependency(name=match.group(1), version=f"v{match.group(2)}", ecosystem="go", manifest_path=str(path))
            )
    return deps


def parse_cargo_toml(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    in_dependencies = False
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped == "[dependencies]":
            in_dependencies = True
            continue
        if stripped.startswith("[") and stripped.endswith("]") and stripped != "[dependencies]":
            in_dependencies = False
            continue
        if in_dependencies and "=" in stripped:
            name, version = stripped.split("=", maxsplit=1)
            deps.append(
                Dependency(
                    name=name.strip(),
                    version=version.strip().strip('"').lstrip("^~"),
                    ecosystem="cargo",
                    manifest_path=str(path),
                )
            )
    return deps


def parse_dependencies(root_path: Path) -> list[Dependency]:
    discovered: list[Dependency] = []
    for file_path in root_path.rglob("*"):
        if not file_path.is_file():
            continue
        name = file_path.name
        try:
            if name == "requirements.txt":
                discovered.extend(parse_requirements(file_path))
            elif name == "package.json":
                discovered.extend(parse_package_json(file_path))
            elif name == "Gemfile.lock":
                discovered.extend(parse_gemfile_lock(file_path))
            elif name == "pom.xml":
                discovered.extend(parse_pom_xml(file_path))
            elif name == "go.mod":
                discovered.extend(parse_go_mod(file_path))
            elif name == "Cargo.toml":
                discovered.extend(parse_cargo_toml(file_path))
        except Exception:
            continue

    unique = {(dep.name, dep.version, dep.ecosystem, dep.manifest_path): dep for dep in discovered}
    return list(unique.values())
