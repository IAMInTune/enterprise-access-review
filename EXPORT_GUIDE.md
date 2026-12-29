# Export guide

Save every export in the `exports` folder. The script uses the start of the file name to tell which system it came from.

| System | File name | Notes |
| --- | --- | --- |
| AWS | `aws_credentials_<account>.csv` and `aws_authz_<account>.json` | Once per AWS account |
| GCP | `gcp_<org>.json` | Covers the whole organization |
| Azure | `azure_<subscription>.json` | Once per subscription |
| Snowflake | `snowflake_<account>.csv` | Run the query, download as CSV |
| Teleport | `teleport_<cluster>.json` | Once per cluster |
| Active Directory | `ad_<domain>.csv` | Run `export_ad.ps1` |
| Okta | `okta_<org>.csv` | Run `export_okta.py` |
| Anything else | `app_<name>.csv` | Use the format below |

The commands below are for a Mac or Linux terminal, or AWS CloudShell.

**AWS**

    aws iam generate-credential-report
    aws iam get-credential-report --query Content --output text | base64 --decode > exports/aws_credentials_prod.csv
    aws iam get-account-authorization-details --output json > exports/aws_authz_prod.json

If the second command says the report isn't ready, wait a few seconds and try again.

**GCP** (use your organization number)

    gcloud asset search-all-iam-policies --scope=organizations/ORG_NUMBER --format=json > exports/gcp_org.json

**Azure**

    az role assignment list --all --include-inherited --subscription SUBSCRIPTION_ID --output json > exports/azure_prod.json

**Snowflake**

    SELECT u.name, u.email, u.type, u.disabled::string AS disabled,
           u.has_password, u.has_mfa, u.last_success_login, g.role
    FROM snowflake.account_usage.users u
    LEFT JOIN snowflake.account_usage.grants_to_users g
      ON g.grantee_name = u.name
     AND g.deleted_on IS NULL
     AND (g.expires_on IS NULL OR g.expires_on > CURRENT_TIMESTAMP())
    WHERE u.deleted_on IS NULL;

**Teleport**

    tctl get users --format=json > exports/teleport_main.json

**Active Directory** (PowerShell on Windows)

    .\export_ad.ps1

**Okta**

    export OKTA_ORG_URL=https://yourcompany.okta.com
    export OKTA_ACCESS_TOKEN=...
    python export_okta.py

**Other apps** (Salesforce, GitHub, Slack, Workday, Microsoft Entra ID and so on). Use these columns:

    app,account,email,role,last_login,enabled,mfa,account_type

Leave `mfa` or `last_login` blank if the app doesn't tell you. `account_type` is `user`, `service` or `group`.
