// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8693

// ActClaim represents the "act" (actor) claim used to express delegation in RFC 8693.
//
// The outermost "act" claim represents the current actor while nested "act" claims
// represent prior actors in the delegation chain.
//
// See https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1
type ActClaim struct {
	Subject string    `json:"sub"`
	Act     *ActClaim `json:"act,omitempty"`
}

// buildActChain constructs the "act" claim for the issued token. actorSubject is the
// identity of the actor performing the exchange and becomes the outermost (current)
// actor. priorAct is the "act" claim carried by the subject token (if any); it is
// nested beneath the new actor so the delegation chain is preserved.
func buildActChain(actorSubject string, priorAct *ActClaim) *ActClaim {
	return &ActClaim{Subject: actorSubject, Act: priorAct}
}

// parseActClaim converts a raw "act" claim value (as found in token claims) into an
// *ActClaim, returning nil when the value is absent or not shaped like an actor claim.
func parseActClaim(raw interface{}) *ActClaim {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}

	sub, _ := m["sub"].(string)
	if sub == "" {
		return nil
	}

	return &ActClaim{
		Subject: sub,
		Act:     parseActClaim(m["act"]),
	}
}

// mayActPermits reports whether the subject token's "may_act" claim authorizes the
// given actor to act on its behalf. An absent or malformed "may_act" claim denies.
//
// See https://www.rfc-editor.org/rfc/rfc8693.html#section-4.4
func mayActPermits(subjectClaims map[string]interface{}, actorSubject string) bool {
	if subjectClaims == nil || actorSubject == "" {
		return false
	}

	m, ok := subjectClaims["may_act"].(map[string]interface{})
	if !ok {
		return false
	}

	sub, _ := m["sub"].(string)
	return sub != "" && sub == actorSubject
}
