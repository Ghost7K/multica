-- Accounts admitted through the OIDC staff claim (OIDC_STAFF_CLAIM /
-- OIDC_STAFF_VALUES) rather than ACCESS_ALLOWED_EMAILS. A row means "the
-- identity provider vouched for this user at their last OIDC sign-in"; the
-- OIDC sign-in handler inserts it when the claim matches and deletes it when it
-- does not, so removing the role at the provider takes effect on the next
-- sign-in. The access allowlist consults it for requests that no longer carry
-- the provider's claims.
--
-- No foreign key by design (same convention as user_composio_connection):
-- relationships are enforced in the application layer.
CREATE TABLE IF NOT EXISTS user_oidc_staff (
    user_id    UUID PRIMARY KEY,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
