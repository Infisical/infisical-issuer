package auth

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	iamcredentials "google.golang.org/api/iamcredentials/v1"
	sts "google.golang.org/api/sts/v1"
)

func TestShortenLoginErrorPreservesOversizedResponse(t *testing.T) {
	err := fmt.Errorf("%s: %w", strings.Repeat("x", maxLoginErrorLength), &loginResponseTooLargeError{service: "Google IAM Credentials"})
	require.EqualError(t, shortenLoginError(err), "Google IAM Credentials sign-in response exceeds 64 KiB")
}

func TestGoogleLoginResponseLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/token":
			if got := r.Header.Get("Authorization"); got != "" {
				t.Error("STS sent an Authorization header")
			}
		case "/v1/projects/-/serviceAccounts/test:generateIdToken":
			if got := r.Header.Get("Authorization"); got != "Bearer exchanged-token" {
				t.Error("IAM Credentials did not send the exchanged token")
			}
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, strings.Repeat("x", maxLoginResponseBytes+1))
	}))
	t.Cleanup(server.Close)

	t.Run("Google STS", func(t *testing.T) {
		service, err := newGoogleSTSClient(t.Context())
		require.NoError(t, err)
		service.BasePath = server.URL + "/"
		_, err = service.V1.Token(&sts.GoogleIdentityStsV1ExchangeTokenRequest{}).Context(t.Context()).Do()
		require.ErrorContains(t, err, "Google STS sign-in response exceeds 64 KiB")
	})

	t.Run("Google IAM Credentials", func(t *testing.T) {
		service, err := newGoogleIAMCredentialsClient(t.Context(), "exchanged-token")
		require.NoError(t, err)
		service.BasePath = server.URL + "/"
		_, err = service.Projects.ServiceAccounts.GenerateIdToken("projects/-/serviceAccounts/test", &iamcredentials.GenerateIdTokenRequest{}).Context(t.Context()).Do()
		require.ErrorContains(t, err, "Google IAM Credentials sign-in response exceeds 64 KiB")
	})
}

func TestInfisicalLoginResponseLimit(t *testing.T) {
	for _, test := range []struct {
		name       string
		size       int
		compressed bool
	}{
		{name: "at the limit", size: maxLoginResponseBytes},
		{name: "above the limit", size: maxLoginResponseBytes + 1},
		{name: "above the limit after decompression", size: maxLoginResponseBytes + 1, compressed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			const token = `{"accessToken":"infisical-token"}`
			body := token + strings.Repeat(" ", test.size-len(token))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var writer io.Writer = w
				if test.compressed {
					w.Header().Set("Content-Encoding", "gzip")
					compressed := gzip.NewWriter(w)
					defer func() { _ = compressed.Close() }()
					writer = compressed
				}
				_, _ = io.WriteString(writer, body)
			}))
			t.Cleanup(server.Close)

			credential, err := postGCPLogin(t.Context(), server.URL, nil, "identity-id", "google-token")
			if test.size > maxLoginResponseBytes {
				require.EqualError(t, err, "Infisical sign-in response exceeds 64 KiB")
				return
			}
			require.NoError(t, err)
			require.Equal(t, "infisical-token", credential.AccessToken)
		})
	}
}
