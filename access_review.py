"""Enterprise user access review.

Reads access exports from AWS, GCP, Azure, Snowflake, Teleport, Active
Directory, Okta and any other app, compares them with an employee list, and
writes a review sheet for managers plus a summary.

It works only on exported files. It never connects to a system and never
changes anyone's access.

Usage:
    python access_review.py --exports sample_exports --employees sample_employees.csv
"""
import argparse
import csv
import fnmatch
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import date, datetime
from pathlib import Path

INACTIVE_DAYS = 90
OUTPUT_COLUMNS = [
    "priority", "suggested_action", "findings", "system", "account", "account_type",
    "employee", "department", "employment_status", "role", "scope", "last_login",
    "enabled", "reviewer", "decision", "decided_by", "decision_date", "comments",
]

# Roles that count as privileged. * matches anything; capitals don't matter.
# Add your own custom admin roles here.
PRIVILEGED = {
    "AWS": ["administratoraccess", "iamfullaccess", "poweruseraccess", "* [full admin]"],
    "GCP": ["roles/owner", "roles/editor", "roles/*admin",
            "roles/iam.serviceaccounttokencreator", "roles/iam.serviceaccountuser"],
    "Azure": ["owner", "contributor", "*administrator*"],
    "Snowflake": ["accountadmin", "securityadmin", "sysadmin", "useradmin",
                  "orgadmin", "globalorgadmin"],
    "Teleport": ["editor", "*admin*", "login: root"],
    "Active Directory": ["domain admins", "enterprise admins", "schema admins",
                         "administrators", "account operators", "backup operators",
                         "server operators", "print operators", "dnsadmins",
                         "group policy creator owners"],
    "Okta": ["*admin*"],
}
PRIVILEGED_OTHER_APPS = ["*admin*", "*owner*", "*superuser*"]

# finding: (priority, suggested action). 1 is the most urgent.
RULES = {
    "TERMINATED EMPLOYEE HAS ACCESS": (1, "Remove"),
    "PUBLIC ACCESS": (1, "Confirm it is intended"),
    "ROOT ACCESS KEY ACTIVE": (1, "Delete the key"),
    "NOT IN EMPLOYEE LIST": (2, "Investigate"),
    "NO MFA": (2, "Enable MFA"),
    "DELETED IDENTITY STILL LISTED": (2, "Remove"),
    "GUEST ACCOUNT": (2, "Confirm need"),
    "INACTIVE": (3, "Confirm need"),
    "PRIVILEGED ROLE": (3, "Confirm need"),
    "SERVICE ACCOUNT": (4, "Confirm owner"),
    "GROUP GRANT": (4, "Review members"),
}


# ---------- Helpers ----------

def read_csv(path):
    """Return rows with lowercase column names and trimmed values."""
    with open(path, encoding="utf-8-sig", newline="") as file:
        return [{(k or "").strip().lower(): (v or "").strip()
                 for k, v in row.items() if not isinstance(v, list)}
                for row in csv.DictReader(file)]


def need_columns(rows, *names):
    """Stop with a clear message if an export lacks expected columns."""
    missing = [n for n in names if rows and n not in rows[0]]
    if missing:
        raise ValueError(f"missing column(s): {', '.join(missing)}")


def read_json(path):
    # utf-8-sig and utf-16 cover files saved by PowerShell redirection
    raw = Path(path).read_bytes()
    encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return json.loads(raw.decode(encoding))


def is_true(value):
    return str(value).strip().lower() in ("true", "yes", "1", "active", "enabled")


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse_date(text):
    """Return a date, 'never', or None when the export doesn't say."""
    text = str(text or "").strip()
    if text.lower() == "never":
        return "never"
    if text.lower() in ("", "n/a", "null", "none", "no_information", "not_supported"):
        return None
    match = re.match(r"\d{4}-\d{2}-\d{2}", text)
    if match:
        return date.fromisoformat(match.group())
    match = re.match(r"\d{1,2}/\d{1,2}/\d{4}", text)
    if match:
        return datetime.strptime(match.group(), "%m/%d/%Y").date()
    raise ValueError(f"unrecognized date: {text}")


def grant(system, account, role, email="", scope="", last_login=None, enabled=True,
          mfa=None, kind="user", extra=()):
    """Build one access record in the shared format."""
    return {"system": system, "account": account, "role": role or "(no role)",
            "email": email.lower(), "scope": scope, "last_login": last_login,
            "enabled": enabled, "mfa": mfa, "kind": kind, "extra": list(extra)}


# ---------- One reader per system ----------

def read_aws_credentials(path):
    """AWS IAM credential report: sign-in health of each IAM user."""
    rows = read_csv(path)
    need_columns(rows, "user", "arn", "password_enabled", "mfa_active")
    for row in rows:
        root = row["user"] == "<root_account>"
        keys = [n for n in ("1", "2") if is_true(row.get(f"access_key_{n}_active"))]
        has_password = is_true(row["password_enabled"])
        used = [parse_date(row.get("password_last_used"))]
        used += [parse_date(row.get(f"access_key_{n}_last_used_date")) for n in keys]
        used = [d for d in used if isinstance(d, date)]
        parts = (["password"] if has_password else []) + (["access key"] if keys else [])
        yield grant(
            "AWS", row["user"], "sign-in: " + (" + ".join(parts) or "none"),
            scope=row["arn"], last_login=max(used) if used else None,
            enabled=root or bool(parts), kind="root" if root else "user",
            mfa=is_true(row["mfa_active"]) if (has_password or root) else None,
            extra=["ROOT ACCESS KEY ACTIVE"] if root and keys else [])


def statements(document):
    return [s for s in as_list((document or {}).get("Statement")) if isinstance(s, dict)]


def is_full_admin(document):
    return any(s.get("Effect") == "Allow" and "Condition" not in s
               and {"*", "*:*"} & set(as_list(s.get("Action")))
               and "*" in as_list(s.get("Resource"))
               for s in statements(document))


def trusts_everyone(document):
    for s in statements(document):
        principal = s.get("Principal")
        if isinstance(principal, dict):
            principal = principal.get("AWS")
        if s.get("Effect") == "Allow" and "Condition" not in s \
                and "*" in as_list(principal):
            return True
    return False


def read_aws_authz(path):
    """AWS account authorization details: policies on users, groups and roles."""
    data = read_json(path)
    full_admin = {p["Arn"] for p in data.get("Policies", [])
                  if any(v.get("IsDefaultVersion") and is_full_admin(v.get("Document"))
                         for v in p.get("PolicyVersionList", []))}

    def names(item, inline_key, prefix=""):
        """List policy names, marking any that allow everything."""
        found = []
        for p in item.get("AttachedManagedPolicies", []):
            mark = " [full admin]" if p["PolicyArn"] in full_admin else ""
            found.append(f"{prefix}{p['PolicyName']}{mark}")
        for p in item.get(inline_key, []):
            mark = " [full admin]" if is_full_admin(p.get("PolicyDocument")) else ""
            found.append(f"{prefix}inline {p['PolicyName']}{mark}")
        return found

    groups = {g["GroupName"]: names(g, "GroupPolicyList", f"via group {g['GroupName']}: ")
              for g in data.get("GroupDetailList", [])}
    for user in data["UserDetailList"]:
        policies = names(user, "UserPolicyList")
        for group in user.get("GroupList", []):
            policies += groups.get(group, [f"via group {group}"])
        for policy in policies or [""]:
            yield grant("AWS", user["UserName"], policy, scope=user["Arn"])
    for role in data.get("RoleDetailList", []):
        if role.get("Path", "").startswith("/aws-service-role/"):
            continue    # created and managed by AWS itself
        extra = (["PUBLIC ACCESS"]
                 if trusts_everyone(role.get("AssumeRolePolicyDocument")) else [])
        for policy in names(role, "RolePolicyList") or [""]:
            yield grant("AWS", role["RoleName"], policy, scope=role["Arn"],
                        kind="role", extra=extra)


def read_gcp(path):
    """gcloud asset search-all-iam-policies output."""
    for item in read_json(path):
        for binding in item.get("policy", {}).get("bindings", []):
            for member in binding.get("members", []):
                extra, kind = [], "user"
                if member.startswith("deleted:"):
                    extra, kind = ["DELETED IDENTITY STILL LISTED"], "deleted"
                elif member in ("allUsers", "allAuthenticatedUsers"):
                    extra, kind = ["PUBLIC ACCESS"], "public"
                elif member.startswith("serviceAccount:"):
                    kind = "service"
                elif not member.startswith("user:"):
                    kind = "group"      # groups, whole domains, federated pools
                name = member.split(":", 1)[1] if ":" in member else member
                scope = item["resource"]
                if binding.get("condition"):
                    scope += " (conditional)"
                yield grant("GCP", name, binding["role"], scope=scope, kind=kind,
                            email=name if kind == "user" else "", extra=extra)


def read_azure(path):
    """az role assignment list output."""
    kinds = {"User": "user", "Group": "group", "ServicePrincipal": "service",
             "ForeignGroup": "group"}
    for row in read_json(path):
        name = row.get("principalName") or ""
        kind = kinds.get(row.get("principalType"), "user")
        extra = ["GUEST ACCOUNT"] if "#EXT#" in name.upper() else []
        if not name:
            name = row.get("principalId", "unknown")
            if kind != "service":
                kind, extra = "deleted", ["DELETED IDENTITY STILL LISTED"]
        yield grant("Azure", name, row["roleDefinitionName"], scope=row["scope"],
                    kind=kind, email=name if kind == "user" else "", extra=extra)


def read_snowflake(path):
    """Results of the Snowflake query in the README."""
    rows = read_csv(path)
    need_columns(rows, "name", "email", "type", "disabled", "has_password", "has_mfa",
                 "last_success_login", "role")
    for row in rows:
        service = row["type"].upper() in ("SERVICE", "LEGACY_SERVICE")
        # Without a Snowflake password, MFA is handled by your sign-on provider
        checks_mfa = is_true(row["has_password"]) and not service
        yield grant("Snowflake", row["name"], row["role"], email=row["email"],
                    last_login=parse_date(row["last_success_login"] or "never"),
                    enabled=not is_true(row["disabled"]),
                    mfa=is_true(row["has_mfa"]) if checks_mfa else None,
                    kind="service" if service else "user")


def read_teleport(path):
    """tctl get users output."""
    for user in as_list(read_json(path)):
        name, spec = user["metadata"]["name"], user.get("spec", {})
        labels = user["metadata"].get("labels") or {}
        bot = name.startswith("bot-") or "teleport.internal/bot" in labels
        roles = list(spec.get("roles") or [])
        if "root" in ((spec.get("traits") or {}).get("logins") or []):
            roles.append("login: root")
        for role in roles or [""]:
            yield grant("Teleport", name, role, email=name if "@" in name else "",
                        enabled=not (spec.get("status") or {}).get("is_locked", False),
                        kind="service" if bot else "user")


def read_ad(path):
    """CSV from export_ad.ps1."""
    rows = read_csv(path)
    need_columns(rows, "samaccountname", "mail", "enabled", "lastlogondate", "group")
    for row in rows:
        yield grant("Active Directory", row["samaccountname"], row["group"],
                    email=row["mail"], enabled=is_true(row["enabled"]),
                    last_login=parse_date(row["lastlogondate"] or "never"))


def read_okta(path):
    """CSV from export_okta.py."""
    rows = read_csv(path)
    need_columns(rows, "login", "email", "status", "last_login", "role")
    for row in rows:
        yield grant("Okta", row["login"], row["role"], email=row["email"],
                    last_login=parse_date(row["last_login"] or "never"),
                    enabled=row["status"].upper() not in ("SUSPENDED", "DEPROVISIONED"))


def read_other_app(path):
    """Any other app, using the simple format in the README."""
    rows = read_csv(path)
    need_columns(rows, "app", "account", "email", "role", "last_login", "enabled")
    for row in rows:
        kind = row.get("account_type", "").lower() or "user"
        mfa = is_true(row["mfa"]) if row.get("mfa") else None
        yield grant(row["app"], row["account"], row["role"], email=row["email"],
                    last_login=parse_date(row["last_login"]), mfa=mfa, kind=kind,
                    enabled=is_true(row["enabled"]))


# The start of each file name decides which reader is used.
READERS = [
    ("aws_credentials", ".csv", "AWS sign-in", read_aws_credentials),
    ("aws_authz", ".json", "AWS permissions", read_aws_authz),
    ("gcp", ".json", "GCP", read_gcp),
    ("azure", ".json", "Azure", read_azure),
    ("snowflake", ".csv", "Snowflake", read_snowflake),
    ("teleport", ".json", "Teleport", read_teleport),
    ("ad", ".csv", "Active Directory", read_ad),
    ("okta", ".csv", "Okta", read_okta),
    ("app_", ".csv", "Other apps", read_other_app),
]


# ---------- Review ----------

def load_employees(path):
    """Index employees by email and by every listed alias."""
    rows = read_csv(path)
    if not rows:
        raise ValueError("the employee list is empty")
    need_columns(rows, "email", "name", "department", "manager", "status", "aliases")
    index = {}
    for row in rows:
        if row["status"].lower() not in ("active", "leave", "terminated"):
            raise ValueError(f"{row['email']}: status must be active, leave or terminated")
        for key in [row["email"]] + row["aliases"].split(";"):
            key = key.strip().lower()
            if key and index.setdefault(key, row) is not row:
                raise ValueError(f"'{key}' belongs to more than one employee")
    return index


def is_privileged(system, role):
    name = role.lower()
    if name.startswith("via group ") and ": " in name:
        name = name.split(": ", 1)[1]
    patterns = PRIVILEGED.get(system, PRIVILEGED_OTHER_APPS)
    return any(fnmatch.fnmatchcase(name, p.replace("[", "[[]")) for p in patterns)


def find_issues(record, employee, today):
    """Return the findings for one access record."""
    issues = list(record["extra"])
    if not record["enabled"]:
        return issues
    kind = record["kind"]
    if kind == "user":
        if employee is None:
            issues.append("NOT IN EMPLOYEE LIST")
        elif employee["status"].lower() == "terminated":
            issues.append("TERMINATED EMPLOYEE HAS ACCESS")
    if record["mfa"] is False:
        issues.append("NO MFA")
    last = record["last_login"]
    unused = last == "never" or (last and (today - last).days > INACTIVE_DAYS)
    if unused and kind != "root":   # an unused root account is what you want
        issues.append("INACTIVE")
    if is_privileged(record["system"], record["role"]):
        issues.append("PRIVILEGED ROLE")
    if kind == "service":
        issues.append("SERVICE ACCOUNT")
    if kind == "group":
        issues.append("GROUP GRANT")
    return issues


def review(records, employees, today):
    """Turn access records into review-sheet rows, most urgent first."""
    rows = []
    for record in records:
        employee = None
        if record["kind"] == "user":
            employee = employees.get(record["email"]) \
                or employees.get(record["account"].lower())
        issues = sorted(find_issues(record, employee, today), key=lambda i: RULES[i][0])
        priority, action = RULES[issues[0]] if issues else (5, "Review")
        if not record["enabled"] and not issues:
            action = "None (disabled)"
        reviewer = (employee or {}).get("manager") or "UNASSIGNED"
        if employee and reviewer.lower() == employee["email"].lower():
            reviewer = "UNASSIGNED"     # nobody approves their own access
        rows.append({
            "priority": priority, "suggested_action": action,
            "findings": "; ".join(issues), "system": record["system"],
            "account": record["account"], "account_type": record["kind"],
            "employee": (employee or {}).get("name", ""),
            "department": (employee or {}).get("department", ""),
            "employment_status": (employee or {}).get("status", ""),
            "role": record["role"], "scope": record["scope"],
            "last_login": record["last_login"] or "unknown",
            "enabled": "yes" if record["enabled"] else "no", "reviewer": reviewer,
            "decision": "", "decided_by": "", "decision_date": "", "comments": "",
        })
    return sorted(rows, key=lambda r: (r["priority"], r["system"], r["account"], r["role"]))


def safe_cell(value):
    """Stop a spreadsheet from running a cell as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def load_exports(folder):
    """Read every export. Return records, a log of files read, and problems."""
    records, log, problems, seen = [], [], [], set()
    for path in sorted(p for p in folder.iterdir()
                       if p.is_file() and not p.name.startswith(".")):
        match = next((r for r in READERS if path.name.lower().startswith(r[0])
                      and path.suffix.lower() == r[1]), None)
        if match is None:
            problems.append(f"{path.name}: file name not recognized, so NOT reviewed")
            continue
        try:
            found = list(match[3](path))
        except (ValueError, KeyError, TypeError, AttributeError, OSError) as error:
            problems.append(f"{path.name}: could not be read, so NOT reviewed "
                            f"({type(error).__name__}: {error})")
            continue
        if not found:
            problems.append(f"{path.name}: no access records found. Check the export.")
            continue
        seen.add(match[2])
        records += found
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        log.append(f"{path.name}: {len(found)} records, SHA-256 {digest}")
    missing = [r[2] for r in READERS if r[2] not in seen]
    return records, log, problems, missing


def write_outputs(folder, rows, log, problems, missing, today):
    folder.mkdir(parents=True, exist_ok=True)
    sheet = folder / f"access_review_{today}.csv"
    summary = folder / f"summary_{today}.txt"
    if sheet.exists():
        raise FileExistsError(f"{sheet} already exists. Move it first so that "
                              "reviewers' decisions aren't overwritten.")
    with open(sheet, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows({k: safe_cell(v) for k, v in row.items()} for row in rows)
    findings = Counter(i for row in rows for i in row["findings"].split("; ") if i)
    lines = [f"ACCESS REVIEW SUMMARY, {today}", "",
             f"Access records: {len(rows)}", "", "Records by system:"]
    lines += [f"  {k}: {v}" for k, v in sorted(Counter(r["system"] for r in rows).items())]
    lines += ["", "Findings (a record can have several):"]
    lines += [f"  {name}: {findings[name]}" for name in RULES if findings[name]]
    lines += ["", "PROBLEMS TO FIX:"] + [f"  {p}" for p in problems or ["none"]]
    lines += ["", "NOT REVIEWED (no usable export):"] + [f"  {m}" for m in missing or ["none"]]
    lines += ["", "Files read:"] + [f"  {entry}" for entry in log]
    summary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sheet, summary, lines


def main():
    parser = argparse.ArgumentParser(description="Review user access from exports.")
    parser.add_argument("--exports", type=Path, default=Path("exports"))
    parser.add_argument("--employees", type=Path, default=Path("employees.csv"))
    parser.add_argument("--output", type=Path, default=Path("review_output"))
    args = parser.parse_args()
    today = date.today()
    try:
        employees = load_employees(args.employees)
        records, log, problems, missing = load_exports(args.exports)
        rows = review(records, employees, today)
        sheet, summary, lines = write_outputs(args.output, rows, log, problems,
                                              missing, today)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}")
        return 2
    print("\n".join(lines[:lines.index("Files read:")]))
    print(f"Review sheet: {sheet}\nSummary: {summary}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
