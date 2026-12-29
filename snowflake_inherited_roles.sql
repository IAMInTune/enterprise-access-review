-- Every active user with the roles they hold directly AND through other roles.
-- Read-only. One row per user, per path to a role.
WITH RECURSIVE role_tree AS (
    -- Start: roles granted straight to a user
    SELECT g.grantee_name AS user_name,
           g.role AS granted_role,
           g.role AS effective_role,
           0 AS steps,
           g.role::string AS role_path
    FROM snowflake.account_usage.grants_to_users g
    WHERE g.deleted_on IS NULL
      AND (g.expires_on IS NULL OR g.expires_on > CURRENT_TIMESTAMP())

    UNION ALL

    -- Repeat: add each role found inside the roles above
    SELECT t.user_name,
           t.granted_role,
           r.name AS effective_role,
           t.steps + 1 AS steps,
           t.role_path || ' > ' || r.name AS role_path
    FROM role_tree t
    JOIN snowflake.account_usage.grants_to_roles r
      ON r.grantee_name = t.effective_role
    WHERE r.granted_on = 'ROLE'
      AND r.granted_to = 'ROLE'
      AND r.privilege = 'USAGE'
      AND r.deleted_on IS NULL
      AND t.steps < 20
)
SELECT u.name, u.email, u.type, u.disabled::string AS disabled,
       u.has_password, u.has_mfa, u.last_success_login,
       t.effective_role AS role,
       t.granted_role,
       t.steps,
       t.role_path
FROM snowflake.account_usage.users u
LEFT JOIN role_tree t
  ON t.user_name = u.name
WHERE u.deleted_on IS NULL
ORDER BY u.name, t.steps, t.effective_role;
