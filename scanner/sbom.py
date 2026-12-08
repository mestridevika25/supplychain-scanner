
import uuid
from datetime import datetime, timezone
from urllib.parse import quote


def make_purl(name, version):
    # scoped packages like @scope/pkg must be written as %40scope/pkg
    return f"pkg:npm/{quote(name, safe='/')}@{version}"


def build_sbom(project, packages, direct):
    """Build a CycloneDX 1.5 SBOM (as a Python dict) from parsed lockfile data."""
    components = {}     # purl -> component (same name+version appears once)
    depends = {}        # purl -> set of purls it depends on

    for pid, p in packages.items():
        purl = make_purl(p.name, p.version)
        components.setdefault(purl, {
            "type": "library",
            "bom-ref": purl,
            "name": p.name,
            "version": p.version,
            "purl": purl,
            "scope": "optional" if p.dev else "required",
        })
        # if any copy of this package is used at runtime, mark it required
        if not p.dev:
            components[purl]["scope"] = "required"
        depends.setdefault(purl, set())
        for dep_id in p.deps:
            d = packages[dep_id]
            depends[purl].add(make_purl(d.name, d.version))

    root_ref = f"root:{project}"
    root_depends = sorted({make_purl(packages[d].name, packages[d].version)
                           for d in direct})

    dependencies = [{"ref": root_ref, "dependsOn": root_depends}]
    for purl in sorted(depends):
        dependencies.append({"ref": purl, "dependsOn": sorted(depends[purl])})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application",
                                      "name": "supplychain-scanner",
                                      "version": "0.1.0"}]},
            "component": {"type": "application", "bom-ref": root_ref,
                          "name": project},
        },
        "components": sorted(components.values(), key=lambda c: c["name"]),
        "dependencies": dependencies,
    }