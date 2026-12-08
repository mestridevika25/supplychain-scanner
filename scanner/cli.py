
import argparse
import json
import sys

import httpx

from .sbom import build_sbom
from .graph import analyse, build_graph, path_to
from .osv import fetch_vuln, parse_vuln, query_batch
from .parser import parse_lockfile
from .scoring import explain, risk_score


def scan(lockfile, top=10):
    project, packages, direct = parse_lockfile(lockfile)
    G = build_graph(packages, direct)
    info = analyse(G)
    print(f"Project: {project}")
    print(f"Packages: {len(packages)} total ({len(direct)} chosen by you, "
          f"{len(packages) - len(direct)} hidden)")

    findings, cache = [], {}
    with httpx.Client(timeout=30) as client:
        vulnerable = query_batch(packages, client)
        for pid, pkg in packages.items():
            for vid in vulnerable.get((pkg.name, pkg.version), []):
                key = (vid, pkg.name)
                if key not in cache:
                    cache[key] = parse_vuln(fetch_vuln(vid, client), pkg.name)
                v = cache[key]
                i = info[pid]
                findings.append({
                    "package": pkg.name,
                    "version": pkg.version,
                    "vuln_id": v["id"],
                    "cves": v["cves"],
                    "summary": v["summary"],
                    "severity": v["severity"],
                    "depth": i["depth"],
                    "affected": i["affected"],
                    "dev": pkg.dev,
                    "via": path_to(G, pid),
                    "fixed": v["fixed"],
                    "risk": risk_score(v["severity"], i["depth"], i["affected"], pkg.dev),
                    "reason": explain(v["severity_label"], i["depth"], i["affected"], pkg.dev),
                })

    findings.sort(key=lambda f: f["risk"], reverse=True)
    print(f"Vulnerabilities found: {len(findings)}\n")
    for n, f in enumerate(findings[:top], 1):
        cve = f["cves"][0] if f["cves"] else f["vuln_id"]
        print(f"{n}. [{f['risk']}] {f['package']}@{f['version']}  ({cve})")
        print(f"   {f['summary']}")
        print(f"   why: {f['reason']}")
        print(f"   via: {f['via']}")
        print(f"   fix: upgrade to {', '.join(f['fixed']) or 'no fix listed'}\n")
    return project, findings, build_sbom(project, packages, direct)


def main():
    parser = argparse.ArgumentParser(prog="scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a package-lock.json")
    s.add_argument("--lockfile", required=True)
    s.add_argument("--output", help="write full report as JSON")
    s.add_argument("--sbom", help="write a CycloneDX SBOM to this file")
    s.add_argument("--top", type=int, default=10)
    s.add_argument("--fail-on", type=float, help="exit with error if any risk >= this")
    args = parser.parse_args()

    project, findings, sbom = scan(args.lockfile, args.top)

    if args.sbom:
        with open(args.sbom, "w", encoding="utf-8") as f:
            json.dump(sbom, f, indent=2)
        print(f"SBOM saved to {args.sbom}")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"project": project, "findings": findings}, f, indent=2)
        print(f"Full report saved to {args.output}")

    if args.fail_on is not None and any(f["risk"] >= args.fail_on for f in findings):
        sys.exit(1)