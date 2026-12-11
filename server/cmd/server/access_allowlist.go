package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/util"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

// accessAllowlistEmailLookup resolves the account email behind credentials
// that carry only a user ID. A missing user resolves to "" and is denied.
func accessAllowlistEmailLookup(queries *db.Queries) auth.UserEmailLookup {
	return func(ctx context.Context, userID string) (string, error) {
		id, err := util.ParseUUID(userID)
		if err != nil {
			return "", nil
		}
		user, err := queries.GetUser(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		return user.Email, nil
	}
}

// accessAllowlistStaffLookup reads the OIDC staff flag the sign-in handler
// maintains in user_oidc_staff. It is wired only when OIDC_STAFF_CLAIM and
// OIDC_STAFF_VALUES are both set, so without them the table is never consulted.
func accessAllowlistStaffLookup(queries *db.Queries) auth.StaffLookup {
	return func(ctx context.Context, userID string) (bool, error) {
		id, err := util.ParseUUID(userID)
		if err != nil {
			return false, nil
		}
		return queries.IsUserOIDCStaff(ctx, id)
	}
}

// accountDeletedLookup backs auth.AccountStates: a user id that does not parse
// or does not exist reads as live, like the allowlist lookup above.
func accountDeletedLookup(queries *db.Queries) auth.AccountDeletedLoader {
	return func(ctx context.Context, userID string) (bool, error) {
		id, err := util.ParseUUID(userID)
		if err != nil {
			return false, nil
		}
		deletedAt, err := queries.GetUserDeletedAt(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return deletedAt.Valid, nil
	}
}
