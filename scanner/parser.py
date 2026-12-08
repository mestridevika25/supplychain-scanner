
import json
from dataclasses import dataclass, field


@dataclass
class Package:
    id: str                 # lockfile path, e.g. "node_modules/a/node_modules/b"
    name: str               # e.g. "b" or "@scope/b"
    version: str
    dev: bool = False       # only used while developing
    deps: list = field(default_factory=list)   # ids of packages this one needs


def _name_from_path(path):
    return path.rsplit("node_modules/", 1)[-1]


def _resolve(parent_id, dep_name, known):
    """Find where npm installed dep_name for this parent:
    first inside the parent's own node_modules, then one level up, etc."""
    base = parent_id
    while True:
        candidate = f"{base}/node_modules/{dep_name}" if base else f"node_modules/{dep_name}"
        if candidate in known:
            return candidate
        if not base:
            return None
        idx = base.rfind("/node_modules/")
        base = base[:idx] if idx != -1 else ""


def parse_lockfile(path):
    """Returns (project_name, packages_by_id, direct_dependency_ids)."""
    with open(path, encoding="utf-8") as f:
        lock = json.load(f)

    if lock.get("lockfileVersion", 1) < 2:
        raise ValueError(
            "Old lockfile format. Delete node_modules and package-lock.json, "
            "then run 'npm install' with npm 7 or newer."
        )

    raw = lock["packages"]
    packages = {}
    for pid, meta in raw.items():
        if pid == "" or meta.get("link") or "version" not in meta:
            continue
        packages[pid] = Package(
            id=pid,
            name=meta.get("name") or _name_from_path(pid),
            version=meta["version"],
            dev=bool(meta.get("dev", False)),
        )

    # link each package to the packages it needs
    for pid, pkg in packages.items():
        meta = raw[pid]
        needs = {**meta.get("dependencies", {}), **meta.get("optionalDependencies", {})}
        for dep_name in needs:
            target = _resolve(pid, dep_name, packages)
            if target:
                pkg.deps.append(target)

    # packages that YOUR project chose directly
    root = raw.get("", {})
    wanted = {**root.get("dependencies", {}),
              **root.get("devDependencies", {}),
              **root.get("optionalDependencies", {})}
    direct = []
    for dep_name in wanted:
        target = _resolve("", dep_name, packages)
        if target:
            direct.append(target)

    return root.get("name", "project"), packages, direct