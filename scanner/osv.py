
BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"

# OSV's npm advisories carry a text severity; convert to a rough 0-10 number.
# (Later upgrade: compute exact CVSS from the vector string with the 'cvss' library.)
SEVERITY_MAP = {"LOW": 3.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 7.5, "CRITICAL": 9.5}


def query_batch(packages, client):
    """Returns {(name, version): [vuln ids]} for packages that have problems."""
    unique = sorted({(p.name, p.version) for p in packages.values()})
    found = {}
    for i in range(0, len(unique), 500):
        chunk = unique[i:i + 500]
        body = {"queries": [
            {"package": {"name": n, "ecosystem": "npm"}, "version": v}
            for n, v in chunk
        ]}
        resp = client.post(BATCH_URL, json=body)
        resp.raise_for_status()
        for key, result in zip(chunk, resp.json()["results"]):
            ids = [v["id"] for v in result.get("vulns", [])]
            if ids:
                found[key] = ids
    return found


def fetch_vuln(vuln_id, client):
    resp = client.get(VULN_URL.format(vuln_id))
    resp.raise_for_status()
    return resp.json()


def parse_vuln(data, package_name):
    label = (data.get("database_specific", {}).get("severity") or "").upper()
    fixed = []
    for aff in data.get("affected", []):
        if aff.get("package", {}).get("name") != package_name:
            continue
        for rng in aff.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixed.append(event["fixed"])
    return {
        "id": data["id"],
        "cves": [a for a in data.get("aliases", []) if a.startswith("CVE-")],
        "summary": data.get("summary", ""),
        "severity": SEVERITY_MAP.get(label, 5.0),   # 5.0 = unknown, assume medium
        "severity_label": label or "UNKNOWN",
        "fixed": sorted(set(fixed)),
    }