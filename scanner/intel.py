
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"


def get_kev(client):
    """Set of CVE IDs that are known to be exploited in the wild."""
    try:
        r = client.get(KEV_URL)
        r.raise_for_status()
        return {v["cveID"] for v in r.json().get("vulnerabilities", [])}
    except Exception as e:
        print(f"warning: could not load CISA KEV list ({e})")
        return set()


def get_epss(cves, client):
    """Dict of CVE ID -> exploit probability (0 to 1)."""
    scores = {}
    for i in range(0, len(cves), 50):          # small batches keep URLs short
        chunk = cves[i:i + 50]
        try:
            r = client.get(EPSS_URL, params={"cve": ",".join(chunk)})
            r.raise_for_status()
            for row in r.json().get("data", []):
                scores[row["cve"]] = float(row["epss"])
        except Exception as e:
            print(f"warning: EPSS lookup failed for a batch ({e})")
    return scores