// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	goauth2 "golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	hc "github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/x/configx"
	"github.com/ory/x/httpx"
)

const (
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	tokenTypeIDToken     = "urn:ietf:params:oauth:token-type:id_token"
)

func TestTokenExchange(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	reg := testhelpers.NewRegistryMemory(t, driver.WithConfigOptions(configx.WithValue(config.KeyAccessTokenStrategy, "opaque")))
	reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeEnabled, true)
	reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeAllowedRequestedTypes, []string{tokenTypeAccessToken, tokenTypeIDToken})
	public, admin := testhelpers.NewOAuth2Server(ctx, t, reg)

	newClient := func(t *testing.T, grantTypes []string, scope string, audience []string) (*hc.Client, string) {
		secret := uuid.Must(uuid.NewV4()).String()
		c := &hc.Client{
			Secret:        secret,
			RedirectURIs:  []string{public.URL + "/callback"},
			ResponseTypes: []string{"token"},
			GrantTypes:    grantTypes,
			Scope:         scope,
			Audience:      audience,
		}
		require.NoError(t, reg.ClientManager().CreateClient(ctx, c))
		return c, secret
	}

	// subjectAccessToken mints an access token for the given client via client_credentials.
	subjectAccessToken := func(t *testing.T, clientID, secret, scope string, audience []string) string {
		conf := clientcredentials.Config{
			ClientID:     clientID,
			ClientSecret: secret,
			TokenURL:     reg.Config().OAuth2TokenURL(ctx).String(),
			Scopes:       strings.Split(scope, " "),
			AuthStyle:    goauth2.AuthStyleInHeader,
		}
		if len(audience) > 0 {
			conf.EndpointParams = url.Values{"audience": audience}
		}
		token, err := conf.Token(ctx)
		require.NoError(t, err)
		return token.AccessToken
	}

	// exchange posts a token exchange request authenticated with the given client.
	exchange := func(t *testing.T, clientID, secret string, params url.Values) (*http.Response, gjson.Result) {
		params.Set("grant_type", string(fosite.GrantTypeTokenExchange))
		req := httpx.MustNewRequest("POST", reg.Config().OAuth2TokenURL(ctx).String(),
			strings.NewReader(params.Encode()), "application/x-www-form-urlencoded")
		req.SetBasicAuth(clientID, secret)

		res, err := public.Client().Do(req)
		require.NoError(t, err)
		defer res.Body.Close() //nolint:errcheck
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res, gjson.ParseBytes(body)
	}

	t.Run("case=impersonation with opaque access token", func(t *testing.T) {
		run := func(strategy string) func(t *testing.T) {
			return func(t *testing.T) {
				reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, strategy)

				cl, secret := newClient(t, []string{"client_credentials", string(fosite.GrantTypeTokenExchange)}, "foobar", []string{"https://api.ory.sh/"})
				subjectToken := subjectAccessToken(t, cl.GetID(), secret, "foobar", []string{"https://api.ory.sh/"})

				res, body := exchange(t, cl.GetID(), secret, url.Values{
					"subject_token":      {subjectToken},
					"subject_token_type": {tokenTypeAccessToken},
					"scope":              {"foobar"},
				})
				require.Equalf(t, http.StatusOK, res.StatusCode, "%s", body.Raw)

				assert.NotEmpty(t, body.Get("access_token").String())
				assert.EqualValues(t, "bearer", body.Get("token_type").String())
				assert.EqualValues(t, tokenTypeAccessToken, body.Get("issued_token_type").String())

				introspection := testhelpers.IntrospectToken(t, body.Get("access_token").String(), admin)
				assert.True(t, introspection.Get("active").Bool(), "%s", introspection.Raw)
				assert.EqualValues(t, cl.GetID(), introspection.Get("sub").String(), "%s", introspection.Raw)
				assert.EqualValues(t, cl.GetID(), introspection.Get("client_id").String(), "%s", introspection.Raw)
				assert.EqualValues(t, "foobar", introspection.Get("scope").String(), "%s", introspection.Raw)
			}
		}

		t.Run("strategy=opaque", run("opaque"))
		t.Run("strategy=jwt", run("jwt"))
	})

	t.Run("case=impersonation with id_token subject", func(t *testing.T) {
		reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, "opaque")

		cl, secret := newClient(t, []string{string(fosite.GrantTypeTokenExchange)}, "foobar", nil)
		subjectToken := testhelpers.NewIDToken(t, reg, "the-subject")

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":      {subjectToken},
			"subject_token_type": {tokenTypeIDToken},
		})
		require.Equalf(t, http.StatusOK, res.StatusCode, "%s", body.Raw)

		introspection := testhelpers.IntrospectToken(t, body.Get("access_token").String(), admin)
		assert.True(t, introspection.Get("active").Bool(), "%s", introspection.Raw)
		assert.EqualValues(t, "the-subject", introspection.Get("sub").String(), "%s", introspection.Raw)
	})

	t.Run("case=delegation sets act claim", func(t *testing.T) {
		run := func(strategy string) func(t *testing.T) {
			return func(t *testing.T) {
				reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, strategy)

				subjectClient, subjectSecret := newClient(t, []string{"client_credentials", string(fosite.GrantTypeTokenExchange)}, "foobar", nil)
				actorClient, actorSecret := newClient(t, []string{"client_credentials", string(fosite.GrantTypeTokenExchange)}, "foobar", nil)

				subjectToken := subjectAccessToken(t, subjectClient.GetID(), subjectSecret, "foobar", nil)
				actorToken := subjectAccessToken(t, actorClient.GetID(), actorSecret, "foobar", nil)

				res, body := exchange(t, actorClient.GetID(), actorSecret, url.Values{
					"subject_token":      {subjectToken},
					"subject_token_type": {tokenTypeAccessToken},
					"actor_token":        {actorToken},
					"actor_token_type":   {tokenTypeAccessToken},
				})
				require.Equalf(t, http.StatusOK, res.StatusCode, "%s", body.Raw)

				introspection := testhelpers.IntrospectToken(t, body.Get("access_token").String(), admin)
				assert.True(t, introspection.Get("active").Bool(), "%s", introspection.Raw)
				assert.EqualValues(t, subjectClient.GetID(), introspection.Get("sub").String(), "%s", introspection.Raw)
				assert.EqualValues(t, actorClient.GetID(), introspection.Get("ext.act.sub").String(), "%s", introspection.Raw)

				if strategy == "jwt" {
					claims := gjson.ParseBytes(testhelpers.InsecureDecodeJWT(t, body.Get("access_token").String()))
					assert.EqualValues(t, subjectClient.GetID(), claims.Get("sub").String(), "%s", claims.Raw)
					assert.EqualValues(t, actorClient.GetID(), claims.Get("act.sub").String(), "%s", claims.Raw)
				}
			}
		}

		t.Run("strategy=opaque", run("opaque"))
		t.Run("strategy=jwt", run("jwt"))
	})

	t.Run("case=rejects upscoping beyond the subject token", func(t *testing.T) {
		reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, "opaque")

		// The client is allowed "read write" but the subject token only carries "read".
		cl, secret := newClient(t, []string{"client_credentials", string(fosite.GrantTypeTokenExchange)}, "read write", nil)
		subjectToken := subjectAccessToken(t, cl.GetID(), secret, "read", nil)

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":      {subjectToken},
			"subject_token_type": {tokenTypeAccessToken},
			"scope":              {"write"},
		})
		require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
		assert.EqualValues(t, "invalid_scope", body.Get("error").String(), "%s", body.Raw)
	})

	t.Run("case=may_act enforcement", func(t *testing.T) {
		reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, "opaque")
		reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeEnforceMayAct, true)
		t.Cleanup(func() { reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeEnforceMayAct, false) })

		cl, secret := newClient(t, []string{string(fosite.GrantTypeTokenExchange)}, "foobar", nil)

		actorToken := testhelpers.NewIDToken(t, reg, "trusted-actor")
		subjectWithMayAct := testhelpers.NewIDTokenWithClaims(t, reg, jwt.MapClaims{
			"sub":     "the-subject",
			"exp":     time.Now().Add(time.Hour).Unix(),
			"iat":     time.Now().Unix(),
			"may_act": map[string]interface{}{"sub": "trusted-actor"},
		})
		subjectWithoutMayAct := testhelpers.NewIDToken(t, reg, "the-subject")

		t.Run("case=allows the authorized actor", func(t *testing.T) {
			res, body := exchange(t, cl.GetID(), secret, url.Values{
				"subject_token":      {subjectWithMayAct},
				"subject_token_type": {tokenTypeIDToken},
				"actor_token":        {actorToken},
				"actor_token_type":   {tokenTypeIDToken},
			})
			require.Equalf(t, http.StatusOK, res.StatusCode, "%s", body.Raw)

			introspection := testhelpers.IntrospectToken(t, body.Get("access_token").String(), admin)
			assert.EqualValues(t, "the-subject", introspection.Get("sub").String(), "%s", introspection.Raw)
			assert.EqualValues(t, "trusted-actor", introspection.Get("ext.act.sub").String(), "%s", introspection.Raw)
		})

		t.Run("case=denies an actor missing from may_act", func(t *testing.T) {
			res, body := exchange(t, cl.GetID(), secret, url.Values{
				"subject_token":      {subjectWithoutMayAct},
				"subject_token_type": {tokenTypeIDToken},
				"actor_token":        {actorToken},
				"actor_token_type":   {tokenTypeIDToken},
			})
			require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
			assert.EqualValues(t, "invalid_grant", body.Get("error").String(), "%s", body.Raw)
		})
	})

	t.Run("case=issues an id_token when requested", func(t *testing.T) {
		reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, "opaque")

		cl, secret := newClient(t, []string{string(fosite.GrantTypeTokenExchange)}, "foobar", nil)
		subjectToken := testhelpers.NewIDToken(t, reg, "id-token-subject")

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":        {subjectToken},
			"subject_token_type":   {tokenTypeIDToken},
			"requested_token_type": {tokenTypeIDToken},
		})
		require.Equalf(t, http.StatusOK, res.StatusCode, "%s", body.Raw)

		assert.EqualValues(t, tokenTypeIDToken, body.Get("issued_token_type").String())
		assert.EqualValues(t, "N_A", body.Get("token_type").String())

		claims := gjson.ParseBytes(testhelpers.InsecureDecodeJWT(t, body.Get("access_token").String()))
		assert.EqualValues(t, "id-token-subject", claims.Get("sub").String(), "%s", claims.Raw)
	})

	t.Run("case=fails when feature is disabled", func(t *testing.T) {
		reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeEnabled, false)
		t.Cleanup(func() { reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeEnabled, true) })

		cl, secret := newClient(t, []string{"client_credentials", string(fosite.GrantTypeTokenExchange)}, "foobar", nil)
		subjectToken := subjectAccessToken(t, cl.GetID(), secret, "foobar", nil)

		// Re-enable to mint, then disable for the exchange.
		reg.Config().MustSet(ctx, config.KeyOAuth2GrantTokenExchangeEnabled, false)
		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":      {subjectToken},
			"subject_token_type": {tokenTypeAccessToken},
		})
		require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
		// When the feature is disabled no handler accepts the grant type, so fosite reports invalid_request.
		assert.EqualValues(t, "invalid_request", body.Get("error").String(), "%s", body.Raw)
	})

	t.Run("case=fails when client lacks the grant type", func(t *testing.T) {
		cl, secret := newClient(t, []string{"client_credentials"}, "foobar", nil)
		subjectToken := subjectAccessToken(t, cl.GetID(), secret, "foobar", nil)

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":      {subjectToken},
			"subject_token_type": {tokenTypeAccessToken},
		})
		require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
		assert.EqualValues(t, "unauthorized_client", body.Get("error").String(), "%s", body.Raw)
	})

	t.Run("case=fails when subject_token is missing", func(t *testing.T) {
		cl, secret := newClient(t, []string{string(fosite.GrantTypeTokenExchange)}, "foobar", nil)

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token_type": {tokenTypeAccessToken},
		})
		require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
		assert.EqualValues(t, "invalid_request", body.Get("error").String(), "%s", body.Raw)
	})

	t.Run("case=fails when subject_token is invalid", func(t *testing.T) {
		cl, secret := newClient(t, []string{string(fosite.GrantTypeTokenExchange)}, "foobar", nil)

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":      {"this-is-not-a-valid-token"},
			"subject_token_type": {tokenTypeAccessToken},
		})
		require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
		assert.EqualValues(t, "invalid_grant", body.Get("error").String(), "%s", body.Raw)
	})

	t.Run("case=fails when audience is not allowed", func(t *testing.T) {
		reg.Config().MustSet(ctx, config.KeyAccessTokenStrategy, "opaque")

		cl, secret := newClient(t, []string{"client_credentials", string(fosite.GrantTypeTokenExchange)}, "foobar", []string{"https://api.ory.sh/"})
		subjectToken := subjectAccessToken(t, cl.GetID(), secret, "foobar", []string{"https://api.ory.sh/"})

		res, body := exchange(t, cl.GetID(), secret, url.Values{
			"subject_token":      {subjectToken},
			"subject_token_type": {tokenTypeAccessToken},
			"audience":           {"https://not-allowed.example.com/"},
		})
		require.Equalf(t, http.StatusBadRequest, res.StatusCode, "%s", body.Raw)
		assert.EqualValues(t, "invalid_target", body.Get("error").String(), "%s", body.Raw)
	})
}
