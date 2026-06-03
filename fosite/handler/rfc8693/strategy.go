// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"
	"time"

	"github.com/ory/hydra/v2/fosite"
)

// IDTokenValidatorIssuer validates incoming OpenID Connect ID tokens (used as the
// subject_token or actor_token of a token exchange request) and issues new ID tokens
// (when requested_token_type is an ID token).
//
// It exists so the rfc8693 handler does not depend on the openid package directly;
// the compose package provides an adapter that wraps openid.DefaultStrategy.
type IDTokenValidatorIssuer interface {
	// ValidateIDToken decodes and validates an ID token, returning its claims.
	ValidateIDToken(ctx context.Context, token string) (claims map[string]interface{}, err error)

	// GenerateIDToken mints an ID token for the given request.
	GenerateIDToken(ctx context.Context, lifespan time.Duration, requester fosite.Requester) (token string, err error)
}

// IDTokenValidatorIssuerProvider provides an IDTokenValidatorIssuer.
type IDTokenValidatorIssuerProvider interface {
	IDTokenValidatorIssuer() IDTokenValidatorIssuer
}
