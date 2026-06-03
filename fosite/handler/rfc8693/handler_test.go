// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildActChain(t *testing.T) {
	t.Run("case=impersonation has no prior actor", func(t *testing.T) {
		act := buildActChain("actor@example.com", nil)
		assert.Equal(t, "actor@example.com", act.Subject)
		assert.Nil(t, act.Act)
	})

	t.Run("case=nests the prior actor chain", func(t *testing.T) {
		prior := &ActClaim{Subject: "previous@example.com"}
		act := buildActChain("actor@example.com", prior)
		assert.Equal(t, "actor@example.com", act.Subject)
		require.NotNil(t, act.Act)
		assert.Equal(t, "previous@example.com", act.Act.Subject)
	})
}

func TestParseActClaim(t *testing.T) {
	t.Run("case=returns nil for non-actor values", func(t *testing.T) {
		assert.Nil(t, parseActClaim(nil))
		assert.Nil(t, parseActClaim("not-a-map"))
		assert.Nil(t, parseActClaim(map[string]interface{}{"no_sub": "x"}))
	})

	t.Run("case=parses a nested chain", func(t *testing.T) {
		raw := map[string]interface{}{
			"sub": "admin@example.com",
			"act": map[string]interface{}{
				"sub": "service@example.com",
			},
		}
		act := parseActClaim(raw)
		require.NotNil(t, act)
		assert.Equal(t, "admin@example.com", act.Subject)
		require.NotNil(t, act.Act)
		assert.Equal(t, "service@example.com", act.Act.Subject)
		assert.Nil(t, act.Act.Act)
	})
}

func TestMayActPermits(t *testing.T) {
	subjectWithMayAct := map[string]interface{}{
		"may_act": map[string]interface{}{"sub": "actor@example.com"},
	}

	assert.True(t, mayActPermits(subjectWithMayAct, "actor@example.com"))
	assert.False(t, mayActPermits(subjectWithMayAct, "someone-else@example.com"))
	assert.False(t, mayActPermits(map[string]interface{}{}, "actor@example.com"))
	assert.False(t, mayActPermits(nil, "actor@example.com"))
	assert.False(t, mayActPermits(subjectWithMayAct, ""))
}

func TestScopesFromClaims(t *testing.T) {
	t.Run("case=scp string slice", func(t *testing.T) {
		assert.Equal(t, []string{"a", "b"}, scopesFromClaims(map[string]interface{}{"scp": []string{"a", "b"}}))
	})

	t.Run("case=scp interface slice", func(t *testing.T) {
		assert.Equal(t, []string{"a", "b"}, scopesFromClaims(map[string]interface{}{"scp": []interface{}{"a", "b"}}))
	})

	t.Run("case=scope space delimited", func(t *testing.T) {
		assert.Equal(t, []string{"a", "b"}, scopesFromClaims(map[string]interface{}{"scope": "a b"}))
	})

	t.Run("case=no scopes", func(t *testing.T) {
		assert.Nil(t, scopesFromClaims(map[string]interface{}{}))
	})
}

func TestTokenResultFromClaims(t *testing.T) {
	res := tokenResultFromClaims(map[string]interface{}{
		"sub":   "the-subject",
		"scope": "a b",
		"act":   map[string]interface{}{"sub": "the-actor"},
	})

	assert.Equal(t, "the-subject", res.subject)
	assert.Equal(t, []string{"a", "b"}, res.scopes)

	prior := res.priorAct()
	require.NotNil(t, prior)
	assert.Equal(t, "the-actor", prior.Subject)
}
