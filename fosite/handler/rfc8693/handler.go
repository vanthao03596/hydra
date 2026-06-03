// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package rfc8693 implements the OAuth 2.0 Token Exchange grant type.
//
// See https://www.rfc-editor.org/rfc/rfc8693.html
package rfc8693

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/ory/x/errorsx"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/oauth2"
	"github.com/ory/hydra/v2/fosite/handler/openid"
	"github.com/ory/hydra/v2/fosite/token/jwt"
)

var _ fosite.TokenEndpointHandler = (*Handler)(nil)

// Handler implements the RFC 8693 OAuth 2.0 Token Exchange grant type.
type Handler struct {
	Storage interface {
		oauth2.AccessTokenStorageProvider
	}
	Strategy interface {
		oauth2.AccessTokenStrategyProvider
	}
	// AccessTokenSigner decodes stateless JWT access tokens that are presented as the
	// subject_token or actor_token. It may be nil if JWT access tokens are not in use.
	AccessTokenSigner jwt.Signer
	// IDTokenStrategy validates incoming ID tokens and issues new ones. It may be nil
	// if ID tokens are not supported.
	IDTokenStrategy IDTokenValidatorIssuer
	Config          interface {
		fosite.AccessTokenLifespanProvider
		fosite.IDTokenLifespanProvider
		fosite.ScopeStrategyProvider
		fosite.AudienceStrategyProvider
		fosite.AccessTokenIssuerProvider
		fosite.TokenExchangeConfigProvider
	}
}

// tokenResult is the normalized outcome of validating a subject_token or actor_token.
type tokenResult struct {
	subject string
	scopes  []string
	claims  map[string]interface{}
}

// priorAct returns the "act" claim carried by the token, if any.
func (r *tokenResult) priorAct() *ActClaim {
	if r == nil {
		return nil
	}
	return parseActClaim(r.claims["act"])
}

func (h *Handler) CanHandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) bool {
	return h.Config.GetTokenExchangeIsEnabled(ctx) &&
		requester.GetGrantTypes().ExactOne(string(fosite.GrantTypeTokenExchange))
}

func (h *Handler) CanSkipClientAuth(ctx context.Context, _ fosite.AccessRequester) bool {
	return h.Config.GetTokenExchangeCanSkipClientAuth(ctx)
}

// HandleTokenEndpointRequest implements https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	client := request.GetClient()
	if !h.CanSkipClientAuth(ctx, request) && !client.GetGrantTypes().Has(string(fosite.GrantTypeTokenExchange)) {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not allowed to use authorization grant %q.", fosite.GrantTypeTokenExchange))
	}

	form := request.GetRequestForm()

	subjectToken := form.Get("subject_token")
	if subjectToken == "" {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint(`The mandatory "subject_token" parameter is missing.`))
	}

	subjectTokenType := form.Get("subject_token_type")
	if subjectTokenType == "" {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint(`The mandatory "subject_token_type" parameter is missing.`))
	}
	if !slices.Contains(h.Config.GetTokenExchangeAllowedSubjectTokenTypes(ctx), subjectTokenType) {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The subject token type %q is not supported.", subjectTokenType))
	}

	requestedTokenType := form.Get("requested_token_type")
	if requestedTokenType == "" {
		requestedTokenType = fosite.TokenTypeURNAccessToken
	}
	if !slices.Contains(h.Config.GetTokenExchangeAllowedRequestedTokenTypes(ctx), requestedTokenType) {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The requested token type %q is not supported.", requestedTokenType))
	}

	subject, err := h.validateToken(ctx, request, subjectToken, subjectTokenType, "subject_token")
	if err != nil {
		return err
	}
	if subject.subject == "" {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint(`The "subject_token" does not contain a subject ("sub") claim.`))
	}

	// Optional delegation via actor_token.
	actorToken := form.Get("actor_token")
	actorTokenType := form.Get("actor_token_type")
	var actor *tokenResult
	switch {
	case actorToken != "" && actorTokenType == "":
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint(`The "actor_token_type" parameter is required when "actor_token" is set.`))
	case actorToken == "" && actorTokenType != "":
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint(`The "actor_token" parameter is required when "actor_token_type" is set.`))
	case actorToken != "":
		if !slices.Contains(h.Config.GetTokenExchangeAllowedSubjectTokenTypes(ctx), actorTokenType) {
			return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The actor token type %q is not supported.", actorTokenType))
		}
		if actor, err = h.validateToken(ctx, request, actorToken, actorTokenType, "actor_token"); err != nil {
			return err
		}
		if actor.subject == "" {
			return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint(`The "actor_token" does not contain a subject ("sub") claim.`))
		}
	}

	// Scope authorization. The client must be allowed the scope and the exchanged token
	// may not be granted more scope than the subject token already had (downscoping only).
	scopeStrategy := h.Config.GetScopeStrategy(ctx)
	for _, scope := range request.GetRequestedScopes() {
		if !scopeStrategy(client.GetScopes(), scope) {
			return errorsx.WithStack(fosite.ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope %q.", scope))
		}
		if len(subject.scopes) > 0 && !scopeStrategy(subject.scopes, scope) {
			return errorsx.WithStack(fosite.ErrInvalidScope.WithHintf("The subject token is not allowed to request scope %q.", scope))
		}
		request.GrantScope(scope)
	}

	// Audience authorization. RFC 8693 lets clients target the issued token via both the
	// "audience" and "resource" parameters; both are validated against the client.
	audienceStrategy := h.Config.GetAudienceStrategy(ctx)
	requestedAudience := append([]string{}, request.GetRequestedAudience()...)
	for _, resource := range form["resource"] {
		if resource != "" {
			requestedAudience = append(requestedAudience, resource)
		}
	}
	for _, audience := range requestedAudience {
		if err := audienceStrategy(client.GetAudience(), []string{audience}); err != nil {
			return errorsx.WithStack(fosite.ErrInvalidTarget.WithHintf("The OAuth 2.0 Client is not allowed to request audience %q.", audience).WithWrap(err).WithDebug(err.Error()))
		}
		request.GrantAudience(audience)
	}

	// Enforce may_act for delegation, when configured.
	if actor != nil && h.Config.GetTokenExchangeEnforceMayAct(ctx) && !mayActPermits(subject.claims, actor.subject) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHintf("The subject token does not authorize the actor %q to act on its behalf.", actor.subject))
	}

	session, ok := request.GetSession().(extendedSession)
	if !ok {
		return errorsx.WithStack(fosite.ErrServerError.WithHintf("The session must implement the required interfaces but got type: %T", request.GetSession()))
	}

	session.SetSubject(subject.subject)
	if oidcSession, ok := request.GetSession().(openid.Session); ok {
		oidcSession.IDTokenClaims().Subject = subject.subject
	}

	if actor != nil {
		act := buildActChain(actor.subject, subject.priorAct())
		session.GetExtraClaims()["act"] = act
		if oidcSession, ok := request.GetSession().(openid.Session); ok {
			oidcSession.IDTokenClaims().Add("act", act)
		}
	}

	atLifespan := fosite.GetEffectiveLifespan(client, fosite.GrantTypeTokenExchange, fosite.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
	session.SetExpiresAt(fosite.AccessToken, time.Now().UTC().Add(atLifespan).Round(time.Second))

	return nil
}

// PopulateTokenEndpointResponse implements https://www.rfc-editor.org/rfc/rfc8693.html#section-2.2
func (h *Handler) PopulateTokenEndpointResponse(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	if !h.CanSkipClientAuth(ctx, request) && !request.GetClient().GetGrantTypes().Has(string(fosite.GrantTypeTokenExchange)) {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not allowed to use authorization grant %q.", fosite.GrantTypeTokenExchange))
	}

	requestedTokenType := request.GetRequestForm().Get("requested_token_type")
	if requestedTokenType == "" {
		requestedTokenType = fosite.TokenTypeURNAccessToken
	}

	switch requestedTokenType {
	case fosite.TokenTypeURNAccessToken:
		if err := h.issueAccessToken(ctx, request, response); err != nil {
			return err
		}
	case fosite.TokenTypeURNIDToken:
		if err := h.issueIDToken(ctx, request, response); err != nil {
			return err
		}
	default:
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The requested token type %q is not supported.", requestedTokenType))
	}

	// RFC 8693 §2.2.1 requires the issued_token_type to be returned.
	response.SetExtra("issued_token_type", requestedTokenType)
	return nil
}

func (h *Handler) issueAccessToken(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	atLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeTokenExchange, fosite.AccessToken, h.Config.GetAccessTokenLifespan(ctx))

	token, signature, err := h.Strategy.AccessTokenStrategy().GenerateAccessToken(ctx, request)
	if err != nil {
		return err
	}
	if err := h.Storage.AccessTokenStorage().CreateAccessTokenSession(ctx, signature, request.Sanitize([]string{})); err != nil {
		return err
	}

	if expiry := request.GetSession().GetExpiresAt(fosite.AccessToken); !expiry.IsZero() {
		atLifespan = time.Until(expiry)
	}

	response.SetAccessToken(token)
	response.SetTokenType(fosite.BearerAccessToken)
	response.SetExpiresIn(atLifespan)
	response.SetScopes(request.GetGrantedScopes())
	return nil
}

func (h *Handler) issueIDToken(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	if h.IDTokenStrategy == nil {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("Issuing ID tokens via token exchange is not supported by this server."))
	}

	lifespan := h.Config.GetIDTokenLifespan(ctx)
	idToken, err := h.IDTokenStrategy.GenerateIDToken(ctx, lifespan, request)
	if err != nil {
		return err
	}

	// Per RFC 8693 §2.2.1 the issued token is returned in "access_token"; "token_type"
	// is set to "N_A" because the issued token is not a usable bearer access token.
	response.SetAccessToken(idToken)
	response.SetTokenType("N_A")
	response.SetExpiresIn(lifespan)
	response.SetScopes(request.GetGrantedScopes())
	return nil
}

// validateToken validates an incoming subject_token or actor_token and returns its
// normalized identity, granted scopes and claims.
func (h *Handler) validateToken(ctx context.Context, request fosite.AccessRequester, token, tokenType, param string) (*tokenResult, error) {
	switch tokenType {
	case fosite.TokenTypeURNAccessToken:
		return h.validateAccessToken(ctx, request, token, param)
	case fosite.TokenTypeURNIDToken:
		return h.validateIDToken(ctx, token, param)
	case fosite.TokenTypeURNJWT:
		return h.validateGenericJWT(ctx, token, param)
	default:
		return nil, errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The token type %q of the %q is not supported.", tokenType, param))
	}
}

func (h *Handler) validateAccessToken(ctx context.Context, request fosite.AccessRequester, token, param string) (*tokenResult, error) {
	// Opaque access tokens are looked up by signature in storage.
	sig := h.Strategy.AccessTokenStrategy().AccessTokenSignature(ctx, token)
	or, lookupErr := h.Storage.AccessTokenStorage().GetAccessTokenSession(ctx, sig, request.GetSession().Clone())
	if lookupErr == nil {
		if err := h.Strategy.AccessTokenStrategy().ValidateAccessToken(ctx, or, token); err != nil {
			return nil, err
		}
		return tokenResultFromRequester(or), nil
	}

	// Stateless JWT access tokens are validated against the access token signer.
	if h.AccessTokenSigner != nil {
		if res, err := h.decodeJWT(ctx, h.AccessTokenSigner, token); err == nil {
			return res, nil
		}
	}

	return nil, errorsx.WithStack(fosite.ErrInvalidGrant.WithHintf("The %q is not a valid access token or has expired.", param).WithWrap(lookupErr).WithDebug(lookupErr.Error()))
}

func (h *Handler) validateIDToken(ctx context.Context, token, param string) (*tokenResult, error) {
	if h.IDTokenStrategy == nil {
		return nil, errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("ID tokens are not supported as the %q.", param))
	}

	claims, err := h.IDTokenStrategy.ValidateIDToken(ctx, token)
	if err != nil {
		return nil, errorsx.WithStack(fosite.ErrInvalidGrant.WithHintf("The %q is not a valid ID token.", param).WithWrap(err).WithDebug(err.Error()))
	}

	return tokenResultFromClaims(claims), nil
}

// validateGenericJWT validates a token presented with the generic JWT token type.
//
// A generic JWT can be either an access token JWT or an ID token. There is no fully
// reliable discriminator between the two in the current token format (see the related
// limitation in handler/oauth2/introspector_jwt.go), so we attempt validation with the
// access token signer first and fall back to the ID token signer.
func (h *Handler) validateGenericJWT(ctx context.Context, token, param string) (*tokenResult, error) {
	if h.AccessTokenSigner != nil {
		if res, err := h.decodeJWT(ctx, h.AccessTokenSigner, token); err == nil {
			return res, nil
		}
	}

	if h.IDTokenStrategy != nil {
		if claims, err := h.IDTokenStrategy.ValidateIDToken(ctx, token); err == nil {
			return tokenResultFromClaims(claims), nil
		}
	}

	return nil, errorsx.WithStack(fosite.ErrInvalidGrant.WithHintf("The %q could not be validated as an access token or ID token JWT.", param))
}

func (h *Handler) decodeJWT(ctx context.Context, signer jwt.Signer, token string) (*tokenResult, error) {
	t, err := signer.Decode(ctx, token)
	if err != nil {
		return nil, err
	}
	if err := t.Claims.Valid(); err != nil {
		return nil, err
	}
	return tokenResultFromClaims(t.Claims), nil
}

func tokenResultFromRequester(r fosite.Requester) *tokenResult {
	res := &tokenResult{
		subject: r.GetSession().GetSubject(),
		scopes:  r.GetGrantedScopes(),
	}
	if ec, ok := r.GetSession().(fosite.ExtraClaimsSession); ok {
		res.claims = ec.GetExtraClaims()
	}
	return res
}

func tokenResultFromClaims(claims map[string]interface{}) *tokenResult {
	res := &tokenResult{claims: claims}
	if sub, ok := claims["sub"].(string); ok {
		res.subject = sub
	}
	res.scopes = scopesFromClaims(claims)
	return res
}

// scopesFromClaims extracts granted scopes from JWT claims, supporting both the
// space-delimited "scope" string and the "scp" array representation.
func scopesFromClaims(claims map[string]interface{}) []string {
	switch scp := claims["scp"].(type) {
	case []string:
		return scp
	case []interface{}:
		scopes := make([]string, 0, len(scp))
		for _, s := range scp {
			if str, ok := s.(string); ok {
				scopes = append(scopes, str)
			}
		}
		return scopes
	}

	if scope, ok := claims["scope"].(string); ok && scope != "" {
		return strings.Split(scope, " ")
	}

	return nil
}

// extendedSession is the session contract required by the token exchange handler.
type extendedSession interface {
	fosite.Session
	fosite.ExtraClaimsSession
	SetSubject(subject string)
}
