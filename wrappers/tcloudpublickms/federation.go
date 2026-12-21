// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package tcloudpublickms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	minCredentialDuration     = 15 * time.Minute
	maxCredentialDuration     = 24 * time.Hour
	defaultCredentialDuration = time.Hour
	federationRequestTimeout  = 10 * time.Second
	expiryMargin              = time.Minute
)

type temporaryCredentials struct {
	accessKey     string
	secretKey     string
	securityToken string
	issuedAt      time.Time
	expiresAt     time.Time
}

func (c *temporaryCredentials) refreshDue(now time.Time) bool {
	return !now.Before(c.issuedAt.Add(c.expiresAt.Sub(c.issuedAt) / 2))
}

func (c *temporaryCredentials) usable(now time.Time) bool {
	return now.Before(c.expiresAt.Add(-expiryMargin))
}

type federatedSource struct {
	iamBaseURL       string
	identityProvider string
	idTokenFile      string
	projectID        string
	duration         time.Duration
	httpClient       *http.Client
	now              func() time.Time
}

func newFederatedSource(identityEndpoint, identityProvider, idTokenFile, projectID string, duration time.Duration) (*federatedSource, error) {
	base, err := iamBaseURL(identityEndpoint)
	if err != nil {
		return nil, err
	}
	if projectID == "" {
		return nil, fmt.Errorf("'project' is required with 'identity_provider' for T Cloud Public KMS wrapper configuration")
	}
	if idTokenFile == "" {
		return nil, fmt.Errorf("'id_token_file' is required with 'identity_provider' for T Cloud Public KMS wrapper configuration")
	}
	if duration < minCredentialDuration || duration > maxCredentialDuration {
		return nil, fmt.Errorf("'credential_duration' must be between %s and %s, got %s", minCredentialDuration, maxCredentialDuration, duration)
	}
	return &federatedSource{
		iamBaseURL:       base,
		identityProvider: identityProvider,
		idTokenFile:      idTokenFile,
		projectID:        projectID,
		duration:         duration,
		httpClient:       &http.Client{Timeout: federationRequestTimeout},
		now:              time.Now,
	}, nil
}

func iamBaseURL(identityEndpoint string) (string, error) {
	u, err := url.Parse(identityEndpoint)
	if err != nil {
		return "", fmt.Errorf("invalid 'identity_endpoint': %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("'identity_endpoint' must be an https URL with a host")
	}
	u.Path = strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), "/v3")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

func (s *federatedSource) fetch(ctx context.Context) (*temporaryCredentials, error) {
	idToken, err := os.ReadFile(s.idTokenFile)
	if err != nil {
		return nil, fmt.Errorf("error reading id_token_file: %w", err)
	}

	tokenRequest := map[string]any{"auth": map[string]any{
		"id_token": map[string]string{"id": strings.TrimSpace(string(idToken))},
		"scope":    map[string]any{"project": map[string]string{"id": s.projectID}},
	}}
	header, _, err := s.post(ctx, "/v3.0/OS-AUTH/id-token/tokens", "X-Idp-Id", s.identityProvider, tokenRequest)
	if err != nil {
		return nil, fmt.Errorf("error exchanging id token for an IAM token: %w", err)
	}
	iamToken := header.Get("X-Subject-Token")
	if iamToken == "" {
		return nil, errors.New("error exchanging id token for an IAM token: response has no X-Subject-Token")
	}

	issuedAt := s.now()
	keyRequest := map[string]any{"auth": map[string]any{"identity": map[string]any{
		"methods": []string{"token"},
		"token":   map[string]int{"duration_seconds": int(s.duration.Seconds())},
	}}}
	_, body, err := s.post(ctx, "/v3.0/OS-CREDENTIAL/securitytokens", "X-Auth-Token", iamToken, keyRequest)
	if err != nil {
		return nil, fmt.Errorf("error obtaining temporary access key: %w", err)
	}

	var issued struct {
		Credential struct {
			Access        string    `json:"access"`
			Secret        string    `json:"secret"`
			SecurityToken string    `json:"securitytoken"`
			ExpiresAt     time.Time `json:"expires_at"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(body, &issued); err != nil {
		return nil, fmt.Errorf("error decoding temporary access key: %w", err)
	}
	c := issued.Credential
	if c.Access == "" || c.Secret == "" || c.SecurityToken == "" || c.ExpiresAt.IsZero() {
		return nil, errors.New("error obtaining temporary access key: response is incomplete")
	}
	if !c.ExpiresAt.After(issuedAt) {
		return nil, errors.New("error obtaining temporary access key: it has already expired")
	}

	return &temporaryCredentials{
		accessKey:     c.Access,
		secretKey:     c.Secret,
		securityToken: c.SecurityToken,
		issuedAt:      issuedAt,
		expiresAt:     c.ExpiresAt,
	}, nil
}

func (s *federatedSource) post(ctx context.Context, path, headerName, headerValue string, payload any) (http.Header, []byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.iamBaseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json;charset=utf8")
	req.Header.Set(headerName, headerValue)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("POST %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusCreated {
		return nil, nil, fmt.Errorf("POST %s: HTTP %d: %.300s", path, resp.StatusCode, body)
	}
	return resp.Header, body, nil
}

type credentialRefresher struct {
	source  *federatedSource
	publish func(*temporaryCredentials)

	mu      sync.Mutex
	current *temporaryCredentials
}

func (r *credentialRefresher) ensure(ctx context.Context, force bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.source.now()
	if !force && r.current != nil && !r.current.refreshDue(now) {
		return nil
	}

	creds, err := r.source.fetch(ctx)
	if err != nil {
		if !force && r.current != nil && r.current.usable(now) {
			return nil
		}
		return err
	}

	r.current = creds
	r.publish(creds)
	return nil
}
