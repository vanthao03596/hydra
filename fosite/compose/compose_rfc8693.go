// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"time"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/oauth2"
	"github.com/ory/hydra/v2/fosite/handler/openid"
	"github.com/ory/hydra/v2/fosite/handler/rfc8693"
	"github.com/ory/hydra/v2/fosite/token/jwt"
)

// RFC8693TokenExchangeFactory creates an OAuth 2.0 Token Exchange (RFC 8693) handler.
func RFC8693TokenExchangeFactory(config fosite.Configurator, storage fosite.Storage, strategy interface{}) interface{} {
	h := &rfc8693.Handler{
		Storage: storage.(interface {
			oauth2.AccessTokenStorageProvider
		}),
		Strategy: strategy.(interface {
			oauth2.AccessTokenStrategyProvider
		}),
		Config: config,
	}

	if p, ok := strategy.(rfc8693.IDTokenValidatorIssuerProvider); ok {
		h.IDTokenStrategy = p.IDTokenValidatorIssuer()
	}
	if p, ok := strategy.(interface{ AccessTokenJWTSigner() jwt.Signer }); ok {
		h.AccessTokenSigner = p.AccessTokenJWTSigner()
	}

	return h
}

// oidcIDTokenAdapter adapts the OpenID Connect strategy and signer to the
// rfc8693.IDTokenValidatorIssuer interface, so the token exchange handler can validate
// and issue ID tokens without depending on the openid package directly.
type oidcIDTokenAdapter struct {
	strategy openid.OpenIDConnectTokenStrategy
	signer   jwt.Signer
}

var _ rfc8693.IDTokenValidatorIssuer = (*oidcIDTokenAdapter)(nil)

func (a *oidcIDTokenAdapter) ValidateIDToken(ctx context.Context, token string) (map[string]interface{}, error) {
	t, err := a.signer.Decode(ctx, token)
	if err != nil {
		return nil, err
	}
	if err := t.Claims.Valid(); err != nil {
		return nil, err
	}
	return t.Claims, nil
}

func (a *oidcIDTokenAdapter) GenerateIDToken(ctx context.Context, lifespan time.Duration, requester fosite.Requester) (string, error) {
	return a.strategy.GenerateIDToken(ctx, lifespan, requester)
}
