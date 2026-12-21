// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package tcloudpublickms

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeIAM struct {
	t           *testing.T
	server      *httptest.Server
	expiresAt   time.Time
	tokenStatus int
	omitSubject bool
	incomplete  bool
	exchanges   atomic.Int32
	lastAKSK    atomic.Int32
}

func newFakeIAM(t *testing.T, expiresAt time.Time) *fakeIAM {
	f := &fakeIAM{t: t, expiresAt: expiresAt, tokenStatus: http.StatusCreated}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v3.0/OS-AUTH/id-token/tokens", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "cce-test", r.Header.Get("X-Idp-Id"))
		var body struct {
			Auth struct {
				IDToken struct {
					ID string `json:"id"`
				} `json:"id_token"`
				Scope struct {
					Project struct {
						ID string `json:"id"`
					} `json:"project"`
				} `json:"scope"`
			} `json:"auth"`
		}
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, "service-account-jwt", body.Auth.IDToken.ID)
		assert.Equal(t, "project-123", body.Auth.Scope.Project.ID)

		f.exchanges.Add(1)
		if !f.omitSubject {
			w.Header().Set("X-Subject-Token", "iam-token")
		}
		w.WriteHeader(f.tokenStatus)
		_, _ = w.Write([]byte(`{"error":{"message":"refused"}}`))
	})
	mux.HandleFunc("POST /v3.0/OS-CREDENTIAL/securitytokens", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "iam-token", r.Header.Get("X-Auth-Token"))
		var body struct {
			Auth struct {
				Identity struct {
					Methods []string `json:"methods"`
					Token   struct {
						DurationSeconds int `json:"duration_seconds"`
					} `json:"token"`
				} `json:"identity"`
			} `json:"auth"`
		}
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, []string{"token"}, body.Auth.Identity.Methods)
		assert.Equal(t, 3600, body.Auth.Identity.Token.DurationSeconds)

		n := f.lastAKSK.Add(1)
		credential := map[string]any{
			"access":        "AK" + string(rune('0'+n)),
			"secret":        "SK",
			"securitytoken": "ST",
			"expires_at":    f.expiresAt.Format(time.RFC3339Nano),
		}
		if f.incomplete {
			delete(credential, "securitytoken")
		}
		w.WriteHeader(http.StatusCreated)
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credential": credential}))
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func writeToken(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("service-account-jwt\n"), 0o600))
	return path
}

func newTestSource(t *testing.T, iam *fakeIAM, now *time.Time) *federatedSource {
	s, err := newFederatedSource(iam.server.URL+"/v3", "cce-test", writeToken(t), "project-123", time.Hour)
	require.NoError(t, err)
	s.httpClient = iam.server.Client()
	s.now = func() time.Time { return *now }
	return s
}

func TestIAMBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://iam.eu-de.otc.t-systems.com:443/v3":  "https://iam.eu-de.otc.t-systems.com:443",
		"https://iam.eu-de.otc.t-systems.com/v3/":     "https://iam.eu-de.otc.t-systems.com",
		"https://iam.eu-nl.otc.t-systems.com":         "https://iam.eu-nl.otc.t-systems.com",
		"https://iam.example.test/prefix/v3?x=1#frag": "https://iam.example.test/prefix",
	} {
		got, err := iamBaseURL(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}

	for _, in := range []string{"http://iam.eu-de.otc.t-systems.com/v3", "iam.eu-de.otc.t-systems.com", "https:///v3"} {
		_, err := iamBaseURL(in)
		require.Error(t, err, in)
	}
}

func TestNewFederatedSourceValidation(t *testing.T) {
	endpoint := "https://iam.eu-de.otc.t-systems.com/v3"
	token := writeToken(t)

	_, err := newFederatedSource(endpoint, "cce-test", token, "", time.Hour)
	require.ErrorContains(t, err, "'project'")

	_, err = newFederatedSource(endpoint, "cce-test", "", "project-123", time.Hour)
	require.ErrorContains(t, err, "'id_token_file'")

	_, err = newFederatedSource(endpoint, "cce-test", token, "project-123", 14*time.Minute)
	require.ErrorContains(t, err, "'credential_duration'")

	_, err = newFederatedSource(endpoint, "cce-test", token, "project-123", 25*time.Hour)
	require.ErrorContains(t, err, "'credential_duration'")
}

func TestFetch(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	iam := newFakeIAM(t, now.Add(time.Hour))
	s := newTestSource(t, iam, &now)

	creds, err := s.fetch(t.Context())
	require.NoError(t, err)
	require.Equal(t, "AK1", creds.accessKey)
	require.Equal(t, "SK", creds.secretKey)
	require.Equal(t, "ST", creds.securityToken)
	require.Equal(t, now, creds.issuedAt)
	require.True(t, creds.expiresAt.Equal(now.Add(time.Hour)))
}

func TestFetchErrors(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	iam := newFakeIAM(t, now.Add(time.Hour))
	iam.tokenStatus = http.StatusForbidden
	_, err := newTestSource(t, iam, &now).fetch(t.Context())
	require.ErrorContains(t, err, "HTTP 403")

	iam = newFakeIAM(t, now.Add(time.Hour))
	iam.omitSubject = true
	_, err = newTestSource(t, iam, &now).fetch(t.Context())
	require.ErrorContains(t, err, "X-Subject-Token")

	iam = newFakeIAM(t, now.Add(time.Hour))
	iam.incomplete = true
	_, err = newTestSource(t, iam, &now).fetch(t.Context())
	require.ErrorContains(t, err, "incomplete")

	iam = newFakeIAM(t, now.Add(-time.Second))
	_, err = newTestSource(t, iam, &now).fetch(t.Context())
	require.ErrorContains(t, err, "expired")

	iam = newFakeIAM(t, now.Add(time.Hour))
	s := newTestSource(t, iam, &now)
	s.idTokenFile = filepath.Join(t.TempDir(), "missing")
	_, err = s.fetch(t.Context())
	require.ErrorContains(t, err, "id_token_file")
}

func TestRefresher(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	iam := newFakeIAM(t, now.Add(time.Hour))
	s := newTestSource(t, iam, &now)

	initial, err := s.fetch(t.Context())
	require.NoError(t, err)

	var published []string
	r := &credentialRefresher{
		source:  s,
		current: initial,
		publish: func(c *temporaryCredentials) { published = append(published, c.accessKey) },
	}

	now = now.Add(29 * time.Minute)
	require.NoError(t, r.ensure(t.Context(), false))
	require.Empty(t, published, "refreshed before half of the lifetime")

	now = now.Add(time.Minute)
	iam.expiresAt = now.Add(time.Hour)
	require.NoError(t, r.ensure(t.Context(), false))
	require.Equal(t, []string{"AK2"}, published)

	iam.tokenStatus = http.StatusServiceUnavailable
	now = now.Add(45 * time.Minute)
	require.NoError(t, r.ensure(t.Context(), false), "a failed refresh must keep credentials that are still valid")
	require.Equal(t, []string{"AK2"}, published)

	require.Error(t, r.ensure(t.Context(), true), "a forced refresh must report the failure")

	now = now.Add(15 * time.Minute)
	require.Error(t, r.ensure(t.Context(), false), "credentials inside the expiry margin must not be used")

	iam.tokenStatus = http.StatusCreated
	iam.expiresAt = now.Add(time.Hour)
	require.NoError(t, r.ensure(t.Context(), true))
	require.Len(t, published, 2)
}

func TestSetConfigRejectsBothCredentialKinds(t *testing.T) {
	w := NewWrapper()
	_, err := w.SetConfig(t.Context(), wrapping.WithDisallowEnvVars(true), wrapping.WithConfigMap(map[string]string{
		"key_id":            "alias/test",
		"project":           "project-123",
		"access_key":        "AK",
		"secret_key":        "SK",
		"identity_provider": "cce-test",
		"id_token_file":     writeToken(t),
	}))
	require.ErrorContains(t, err, "not both")
}

func TestSetConfigRejectsBadCredentialDuration(t *testing.T) {
	w := NewWrapper()
	_, err := w.SetConfig(t.Context(), wrapping.WithDisallowEnvVars(true), wrapping.WithConfigMap(map[string]string{
		"key_id":              "alias/test",
		"project":             "project-123",
		"identity_provider":   "cce-test",
		"id_token_file":       writeToken(t),
		"credential_duration": "forever",
	}))
	require.ErrorContains(t, err, "'credential_duration'")
}
