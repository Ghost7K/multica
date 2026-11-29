-- name: UpsertUserOIDCStaff :exec
INSERT INTO user_oidc_staff (user_id) VALUES ($1)
ON CONFLICT (user_id) DO UPDATE SET updated_at = now();

-- name: DeleteUserOIDCStaffByEmail :exec
DELETE FROM user_oidc_staff
WHERE user_id IN (SELECT id FROM "user" WHERE email = $1);

-- name: IsUserOIDCStaff :one
SELECT EXISTS (SELECT 1 FROM user_oidc_staff WHERE user_id = $1);
