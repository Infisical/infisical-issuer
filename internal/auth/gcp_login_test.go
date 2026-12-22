package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPostGCPLoginOrganization(t *testing.T) {
	const setting = "INFISICAL_AUTH_ORGANIZATION_SLUG"
	t.Setenv(setting, "")
	if err := os.Unsetenv(setting); err != nil {
		t.Fatal(err)
	}

	for _, testcase := range []struct {
		name string
		slug string
	}{
		{name: "selected sub-organization", slug: "example-sub-org"},
		{name: "no sub-organization"},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			if testcase.slug != "" {
				t.Setenv(setting, testcase.slug)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					http.Error(w, "invalid login JSON", http.StatusBadRequest)
					return
				}
				slug, present := body["organizationSlug"]
				if slug != testcase.slug || present != (testcase.slug != "") {
					t.Errorf("organizationSlug = %q, present = %t, want %q, present = %t", slug, present, testcase.slug, testcase.slug != "")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accessToken":"infisical-token"}`))
			}))
			t.Cleanup(server.Close)

			if _, err := postGCPLogin(t.Context(), server.URL, nil, "identity-id", "google-token"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPostGCPLoginErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Access denied: GCP service account not allowed"}`))
	}))
	t.Cleanup(server.Close)

	t.Run("connection failure", func(t *testing.T) {
		// The local server speaks HTTP only, so the request fails during TLS setup.
		address := "https://user:example-password@" + strings.TrimPrefix(server.URL, "http://")
		_, err := postGCPLogin(t.Context(), address, nil, "identity-id", "google-token")
		const want = "could not complete the request to Infisical. Check the issuer address and the connection"
		if err == nil || err.Error() != want {
			t.Fatalf("want %q, got %v", want, err)
		}
	})

	t.Run("Infisical refusal", func(t *testing.T) {
		_, err := postGCPLogin(t.Context(), server.URL, nil, "identity-id", "google-token")
		const want = "403 Forbidden: Access denied: GCP service account not allowed"
		if err == nil || err.Error() != want {
			t.Fatalf("want %q, got %v", want, err)
		}
	})
}
