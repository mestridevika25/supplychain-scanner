
import argparse
import json
import sys

import httpx

from .config import ROLE_WEIGHTS, load_config, role_for
from .graph import analyse, build_graph, path_to
from .intel import get_epss, get_kev
from .osv import fetch_vuln, parse_vuln, query_batch
from .parser import parse_lockfile
from .sbom import build_sbom
from .scoring import explain, risk_score


def scan(lockfile, config, top=10):
    project, packages, direct = parse_lockfile(lockfile)
    G = build_graph(packages, direct)
    info = analyse(G)
    print(f"Project: {project}")
    print(f"Packages: {len(packages)} total ({len(direct)} chosen by you, "
          f"{len(packages) - len(direct)} hidden)")

    findings, cache = [], {}
    with httpx.Client(timeout=httpx.Timeout(60.0, connect=20.0),
                      follow_redirects=True) as client:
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
                    "severity_label": v["severity_label"],
                    "depth": i["depth"],
                    "affected": i["affected"],
                    "dev": pkg.dev,
                    "role": role_for(pkg.name, pkg.dev, config),
                    "via": path_to(G, pid),
                    "fixed": v["fixed"],
                })

        kev = get_kev(client)
        all_cves = sorted({c for f in findings for c in f["cves"]})
        epss = get_epss(all_cves, client) if all_cves else {}

    for f in findings:
        f["kev"] = any(c in kev for c in f["cves"])
        f["epss"] = max((epss.get(c, 0.0) for c in f["cves"]), default=0.0)
        weight = ROLE_WEIGHTS.get(f["role"], 1.0)
        f["risk"] = risk_score(f["severity"], f["depth"], f["affected"],
                               f["epss"], f["kev"], weight)
        f["reason"] = explain(f["severity_label"], f["depth"], f["affected"],
                              f["role"], f["epss"], f["kev"])

    findings.sort(key=lambda f: f["risk"], reverse=True)
    print(f"Vulnerabilities found: {len(findings)} "
          f"({sum(f['kev'] for f in findings)} actively exploited)\n")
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
    s.add_argument("--config", help="path to a .supplychain.yml file")
    s.add_argument("--output", help="write full report as JSON")
    s.add_argument("--sbom", help="write a CycloneDX SBOM to this file")
    s.add_argument("--top", type=int, default=10)
    s.add_argument("--fail-on", type=float, help="exit with error if any risk >= this")
    args = parser.parse_args()

    config = load_config(args.config)
    project, findings, sbom = scan(args.lockfile, config, args.top)

    if args.sbom:
        with open(args.sbom, "w", encoding="utf-8") as f:
            json.dump(sbom, f, indent=2)
        print(f"SBOM saved to {args.sbom}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"project": project, "findings": findings}, f, indent=2)
        print(f"Full report saved to {args.output}")

    threshold = args.fail_on if args.fail_on is not None else config.get("fail_on_risk_score")
    if threshold is not None and any(f["risk"] >= threshold for f in findings):
        print(f"FAIL: a finding has risk >= {threshold}")
        sys.exit(1)