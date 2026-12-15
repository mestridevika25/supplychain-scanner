
import time

import httpx
from cvss import CVSS3

BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"

# Fallback when no CVSS vector is available
SEVERITY_MAP = {"LOW": 3.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 7.5, "CRITICAL": 9.5}


def _request(client, method, url, retries=4, **kwargs):
    """Send a request, retrying on timeouts, network errors and server errors."""
    last = None
    for attempt in range(retries):
        try:
            resp = client.request(method, url, **kwargs)
            if resp.status_code == 429 or resp.status_code >= 500:
                raise httpx.HTTPError(f"server returned {resp.status_code}")
            resp.raise_for_status()
            return resp
        except httpx.HTTPError as e:
            last = e
            time.sleep(2 ** attempt)        # wait 1s, 2s, 4s, 8s
    raise last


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
        resp = _request(client, "POST", BATCH_URL, json=body)
        for key, result in zip(chunk, resp.json()["results"]):
            ids = [v["id"] for v in result.get("vulns", [])]
            if ids:
                found[key] = ids
    return found


def fetch_vuln(vuln_id, client):
    """Details of one vulnerability. If it still fails after retries, return a
    minimal record so the scan can continue."""
    try:
        return _request(client, "GET", VULN_URL.format(vuln_id)).json()
    except httpx.HTTPError as e:
        print(f"warning: could not fetch details for {vuln_id} ({type(e).__name__})")
        return {"id": vuln_id, "summary": "(details could not be fetched)"}


def _cvss_score(data):
    for s in data.get("severity", []):
        if s.get("type") == "CVSS_V3":
            try:
                return float(CVSS3(s["score"]).scores()[0])
            except Exception:
                pass
    return None


def _label_from_score(score):
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MODERATE"
    return "LOW"


def parse_vuln(data, package_name):
    label = (data.get("database_specific", {}).get("severity") or "").upper()
    score = _cvss_score(data)
    if score is not None:
        severity = score
        label = _label_from_score(score)
    else:
        severity = SEVERITY_MAP.get(label, 5.0)     # 5.0 = unknown, assume medium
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
        "severity": severity,
        "severity_label": label or "UNKNOWN",
        "fixed": sorted(set(fixed)),
    }