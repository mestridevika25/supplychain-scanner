
import fnmatch
import os

import yaml

# multiplier applied to the final risk score
ROLE_WEIGHTS = {
    "critical": 1.5,    # payments, login, sessions
    "server": 1.2,      # runs on your server
    "client": 1.0,      # ships to browsers
    "default": 1.0,
    "dev_only": 0.4,    # build and test tools
}


def load_config(path):
    if not path or not os.path.exists(path):
        return {"package_roles": {}, "fail_on_risk_score": None}
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def role_for(name, dev, config):
    """Config wins; otherwise packages flagged dev in the lockfile are dev_only."""
    roles = config.get("package_roles") or {}
    for role, patterns in roles.items():
        for pattern in patterns or []:
            if fnmatch.fnmatch(name, pattern):
                return role
    return "dev_only" if dev else "default"