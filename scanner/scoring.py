

def risk_score(severity, depth, affected, epss=0.0, kev=False, role_weight=1.0):
    """Returns a 0-10 risk score. Weights are a starting point; you will tune them."""
    exposure = 1 / max(depth, 1)         # direct dependency = 1.0, deeper = lower
    reach = min(affected / 10, 1)        # how many other packages depend on it
    base = (0.45 * (severity / 10)
            + 0.20 * epss
            + 0.10 * exposure
            + 0.10 * reach)
    if kev:
        base += 0.25                     # actively exploited: big jump
    base = min(base, 1.0)
    return round(min(10 * base * role_weight, 10.0), 1)


ROLE_TEXT = {
    "critical": "payment/login-related package (weighted up)",
    "server": "runs on the server (weighted up)",
    "dev_only": "dev-only (lower urgency)",
}


def explain(severity_label, depth, affected, role, epss=0.0, kev=False):
    parts = []
    if kev:
        parts.append("ACTIVELY EXPLOITED (CISA KEV)")
    parts.append(f"{severity_label.lower()} severity")
    if epss >= 0.05:
        parts.append(f"{epss:.0%} chance of exploitation soon (EPSS)")
    parts.append("direct dependency" if depth == 1 else f"hidden {depth} levels deep")
    if affected:
        parts.append(f"{affected} other packages depend on it")
    if role in ROLE_TEXT:
        parts.append(ROLE_TEXT[role])
    return ", ".join(parts)