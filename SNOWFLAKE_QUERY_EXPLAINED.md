# Snowflake queries explained

These queries answer: who can log in to Snowflake, how do they sign in, and which roles do they have? Both only read data. They can't change anyone's access.

| Query | Shows | Use it for |
| --- | --- | --- |
| Direct roles (below) | Roles granted straight to each user | A quick review |
| [Inherited roles](snowflake_inherited_roles.sql) | Direct roles plus every role inside them | A full review |

Export one or the other for the review script, not both, or roles will be listed twice.

## Query 1: direct roles

```sql
SELECT u.name, u.email, u.type, u.disabled::string AS disabled,
       u.has_password, u.has_mfa, u.last_success_login, g.role
FROM snowflake.account_usage.users u
LEFT JOIN snowflake.account_usage.grants_to_users g
  ON g.grantee_name = u.name
 AND g.deleted_on IS NULL
 AND (g.expires_on IS NULL OR g.expires_on > CURRENT_TIMESTAMP())
WHERE u.deleted_on IS NULL;
```

### The columns

| Column | Why a reviewer wants it |
| --- | --- |
| `name`, `email` | Match the account to a real employee |
| `type` | Tells people from service accounts. It can be blank |
| `disabled` | Shows if the account is switched off. `::string` turns it into plain text for a clean export |
| `has_password` | Whether they can sign in directly with a Snowflake password |
| `has_mfa` | Whether they have set up multi-factor authentication in Snowflake |
| `last_success_login` | Helps spot unused accounts |
| `role` | The access they were given |

### Line by line

- **`FROM ... users u`** starts with every user, including deleted ones.
- **`LEFT JOIN ... grants_to_users g`** adds each user's roles and keeps users who have none. A regular `JOIN` would drop them.
- **`g.grantee_name = u.name`** matches each role to the person who holds it.
- **`g.deleted_on IS NULL`** ignores roles that were taken away.
- **`g.expires_on IS NULL OR ...`** keeps permanent roles, plus temporary ones that haven't run out.
- **`WHERE u.deleted_on IS NULL`** removes deleted users.

### Why the role filters are in ON, not WHERE

- **In `ON`:** attach only current roles, but keep every user.
- **In `WHERE`:** throw out any row that fails. A user whose only role had expired or been removed would vanish from the report, even though the account still works.

## Query 2: inherited roles

In Snowflake, one role can contain another. If ANALYST contains FINANCE_READ, everyone with ANALYST can also use FINANCE_READ. Query 1 shows only ANALYST. Query 2 shows both.

### How it works

It uses a recursive query, which is a query that keeps feeding its own results back in:

1. **Start** with the roles granted straight to each user (`steps` = 0).
2. **Repeat:** find any roles inside those roles, then any roles inside those.
3. **Stop** when there are no more, or after 20 steps as a safety limit.
4. **Join** the result back to the user list, keeping users with no roles.

### Example result

| NAME | ROLE | GRANTED_ROLE | STEPS | ROLE_PATH |
| --- | --- | --- | --- | --- |
| CARA | ANALYST | ANALYST | 0 | ANALYST |
| CARA | FINANCE_READ | ANALYST | 1 | ANALYST > FINANCE_READ |
| CARA | PAYROLL_READ | ANALYST | 2 | ANALYST > FINANCE_READ > PAYROLL_READ |
| LEE | *(blank)* | *(blank)* | *(blank)* | *(blank)* |

`role_path` shows how Cara reached payroll data. To remove that access, change a link in the path. There is no PAYROLL_READ grant on Cara herself to remove.

A person who can reach the same role in two ways gets two rows. That is useful, because both paths must be closed.

### Check one person

Snowflake can also show one user's full access. Use it to spot-check the query:

```sql
SHOW GRANTS TO USER cara INCLUDE HIERARCHY;
```

## Known limits

- **Delay:** new and removed grants can take up to two hours to appear.
- **Single sign-on:** someone who signs in through a provider such as Okta may show `false` for MFA here but still use it there. A password with no MFA is the bigger concern.
- **Not included:** the PUBLIC role that everyone has, database roles, application roles, and privileges on specific tables.
- **Tested on sample data only.** Try Query 2 on your account and compare a few users with `SHOW GRANTS` before relying on it.

## Permission needed

Use a role that can read Snowflake's `ACCOUNT_USAGE` views. ACCOUNTADMIN can, but the SECURITY_VIEWER database role is a better fit for reviewers because it can do less.

## Snowflake documentation

- [USERS view](https://docs.snowflake.com/en/sql-reference/account-usage/users)
- [GRANTS_TO_USERS view](https://docs.snowflake.com/en/sql-reference/account-usage/grants_to_users)
- [GRANTS_TO_ROLES view](https://docs.snowflake.com/en/sql-reference/account-usage/grants_to_roles)
- [SHOW GRANTS](https://docs.snowflake.com/en/sql-reference/sql/show-grants)
- [Snowflake database roles](https://docs.snowflake.com/en/sql-reference/snowflake-db-roles)
