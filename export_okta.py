"""Export Okta users and their admin roles to a CSV. Read-only.

Set these environment variables first:
    OKTA_ORG_URL       such as https://yourcompany.okta.com
    OKTA_ACCESS_TOKEN  OAuth token with okta.users.read and okta.roles.read
    or OKTA_API_TOKEN  API token created by a read-only admin
"""
import csv
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests   # pip install requests

OUTPUT_FILE = Path("exports/okta_users.csv")
TIMEOUT_SECONDS = 30


def get(session, base, url):
    """GET one page, waiting when Okta says to slow down."""
    if urlsplit(url)[:2] != urlsplit(base)[:2]:
        raise ValueError("Okta returned a link to another site; stopping")
    for _ in range(5):
        response = session.get(url, timeout=TIMEOUT_SECONDS, allow_redirects=False)
        if response.status_code != 429:
            break
        reset = int(response.headers.get("X-Rate-Limit-Reset", time.time() + 30))
        time.sleep(min(max(reset - time.time(), 1), 90))
    if response.status_code != 200:
        raise RuntimeError(f"Okta returned {response.status_code} for {urlsplit(url).path}")
    return response


def list_users(session, base):
    """Yield every user that isn't deactivated."""
    url = f"{base}/api/v1/users?limit=200"
    while url:
        response = get(session, base, url)
        yield from response.json()
        url = response.links.get("next", {}).get("url")


def list_admin_ids(session, base):
    """Return the ids of users who hold an admin role."""
    ids, url = set(), f"{base}/api/v1/iam/assignees/users?limit=100"
    while url:
        page = get(session, base, url).json()
        ids.update(user["id"] for user in page.get("value", []))
        url = ((page.get("_links") or {}).get("next") or {}).get("href")
    return ids


def main():
    base = os.getenv("OKTA_ORG_URL", "").rstrip("/")
    oauth, api_token = os.getenv("OKTA_ACCESS_TOKEN"), os.getenv("OKTA_API_TOKEN")
    if not base.startswith("https://") or not (oauth or api_token):
        print("ERROR: set OKTA_ORG_URL (https://...) and a token first")
        return 2
    session = requests.Session()
    session.headers["Accept"] = "application/json"
    session.headers["Authorization"] = f"Bearer {oauth}" if oauth else f"SSWS {api_token}"
    rows = []
    try:
        admins = list_admin_ids(session, base)
        for user in list_users(session, base):
            roles = [""]
            if user["id"] in admins:
                found = get(session, base, f"{base}/api/v1/users/{user['id']}/roles").json()
                roles = [r.get("label") or r.get("type") for r in found] or [""]
            for role in roles:
                rows.append([user["profile"]["login"], user["profile"].get("email", ""),
                             user["status"], user.get("lastLogin") or "never", role])
    except (requests.RequestException, RuntimeError, ValueError, KeyError) as error:
        print(f"ERROR: export stopped, nothing saved: {error}")
        return 1
    OUTPUT_FILE.parent.mkdir(exist_ok=True)
    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["login", "email", "status", "last_login", "role"])
        writer.writerows(rows)
    print(f"{len(rows)} rows saved to {OUTPUT_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
