  # Enterprise access review

Compares access exports from AWS, GCP, Azure, Snowflake, Teleport, Active Directory, Okta and other apps with an employee list. Produces a review sheet for managers and a summary for your records.

`access_review.py` reads exported files only. It never connects to a system or changes access. The two export scripts are read-only.

## Start here
- [INSTRUCTIONS.md](INSTRUCTIONS.md): how to try it and run a real review
- [EXPORT_GUIDE.md](EXPORT_GUIDE.md): how to export access from each system
- [SNOWFLAKE_QUERY_EXPLAINED.md](SNOWFLAKE_QUERY_EXPLAINED.md): how the Snowflake queries work, in plain language

## Files

| File | What it does |
| --- | --- |
| `access_review.py` | Runs the review |
| `export_okta.py` | Exports Okta users and admin roles |
| `export_ad.ps1` | Exports Active Directory group members |
| `snowflake_inherited_roles.sql` | Lists direct and inherited Snowflake roles |
| `sample_employees.csv`, `sample_exports/` | Made-up data for practice |

## What it flags
| Priority | Finding |
| --- | --- |
| 1 | Terminated employee has access, public access, active AWS root key |
| 2 | Not in employee list, no MFA, deleted identity still listed, guest account |
| 3 | Inactive over 90 days, privileged role |
| 4 | Service account, group grant |
| 5 | Nothing flagged, but still needs a normal review |

Change `INACTIVE_DAYS` and the `PRIVILEGED` list at the top of the script to match your policy.

## Known limits
- **Groups are not opened up** in GCP or Azure. Review their members in Okta, Entra ID or Google Workspace.
- **AWS IAM Identity Center** and **Microsoft Entra ID directory roles** are not in these exports. Add them as `app_` files.
- **GCP** leaves out roles the person exporting isn't allowed to view.
- **Snowflake:** the query in the export guide shows only roles granted directly to users. Use `snowflake_inherited_roles.sql` to include roles inside other roles. New grants can take about two hours to appear.
- **Active Directory** covers only the groups listed in `export_ad.ps1`. Its last sign-in date can lag by up to about two weeks.
- **Teleport, GCP and Azure** exports don't include last sign-in, so it shows as `unknown`. Unknown does not mean active.
- **Custom roles** are only marked privileged if their names match the list. Add yours.
## Before you use it

Run this only on systems you're authorized to review. Check the results before you remove anyone's access.

Product and company names belong to their owners. This project isn't affiliated with or endorsed by them.
