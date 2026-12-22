package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Infisical/infisical-issuer/api/v1alpha1"
	"github.com/Infisical/infisical-issuer/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestGCPIDTokenAuthAuthenticate(t *testing.T) {
	const (
		namespace           = "payments"
		googleAccount       = "issuer@signing-project.iam.gserviceaccount.com"
		workloadPool        = "workload-project.svc.id.goog"
		serviceAccountToken = "kubernetes-token"
		exchangedToken      = "google-access-token"
	)
	serviceAccount := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: "cert-login", Namespace: namespace,
		Annotations: map[string]string{"iam.gke.io/gcp-service-account": googleAccount},
	}}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "infisical-identity", Namespace: namespace},
		Data:       map[string][]byte{"identityId": []byte("identity-id")},
	}
	kubeClient := fake.NewClientBuilder().WithObjects(serviceAccount, secret).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceCreate: func(_ context.Context, _ client.Client, subresource string, obj client.Object, subresourceObj client.Object, _ ...client.SubResourceCreateOption) error {
				require.Equal(t, "token", subresource)
				require.IsType(t, &corev1.ServiceAccount{}, obj)
				require.Equal(t, client.ObjectKeyFromObject(serviceAccount), client.ObjectKeyFromObject(obj))
				req, ok := subresourceObj.(*authenticationv1.TokenRequest)
				require.True(t, ok, "expected a Kubernetes TokenRequest")
				require.Equal(t, []string{workloadPool}, req.Spec.Audiences)
				req.Status.Token = serviceAccountToken
				return nil
			},
		}).Build()

	mux := http.NewServeMux()
	for path, value := range map[string]string{
		"project/project-id":                   "workload-project",
		"instance/attributes/cluster-location": "asia-southeast1",
		"instance/attributes/cluster-name":     "private-cluster",
	} {
		mux.HandleFunc("GET /computeMetadata/v1/"+path, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "Google", r.Header.Get("Metadata-Flavor"))
			w.Header().Set("Metadata-Flavor", "Google")
			_, _ = io.WriteString(w, value)
		})
	}
	expectLoginRequest := func(pattern, authorization, request, response string) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, authorization, r.Header.Get("Authorization"), "authorization for %s", r.URL.Path)
			body, err := io.ReadAll(r.Body)
			if !assert.NoError(t, err) || !assert.JSONEq(t, request, string(body), "request to %s", r.URL.Path) {
				http.Error(w, "unexpected login request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, response)
		})
	}
	expectLoginRequest("POST /v1/token", "", `{
		"grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
		"subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
		"requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
		"subjectToken": "`+serviceAccountToken+`",
		"audience": "identitynamespace:workload-project.svc.id.goog:https://container.googleapis.com/v1/projects/workload-project/locations/asia-southeast1/clusters/private-cluster",
		"scope": "https://www.googleapis.com/auth/iam"
	}`, `{"access_token":"`+exchangedToken+`"}`)
	expectLoginRequest("POST /v1/projects/-/serviceAccounts/"+googleAccount+":generateIdToken", "Bearer "+exchangedToken,
		`{"audience":"identity-id","includeEmail":true}`, `{"token":"google-id-token"}`)
	expectLoginRequest("POST /api/v1/auth/gcp-auth/login", "",
		`{"identityId":"identity-id","jwt":"google-id-token"}`, `{"accessToken":"infisical-token"}`)

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("GCE_METADATA_HOST", server.Listener.Addr().String())
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "googleapis.com")
	t.Setenv("INFISICAL_AUTH_ORGANIZATION_SLUG", "")
	strategy := NewGCPIDTokenAuth(kubeClient)
	strategy.googleClientOptions = []option.ClientOption{option.WithEndpoint(server.URL + "/")}
	spec := &v1alpha1.IssuerSpec{URL: server.URL, Authentication: v1alpha1.Authentication{
		Method: v1alpha1.AuthMethodGCPIDToken,
		GCPIDToken: &v1alpha1.GCPIDTokenAuthConfig{
			IdentityIDRef:     v1alpha1.SecretReference{Name: secret.Name, Namespace: namespace, Key: "identityId"},
			ServiceAccountRef: v1alpha1.NamespacedName{Name: serviceAccount.Name, Namespace: namespace},
		},
	}}

	result, err := strategy.Authenticate(t.Context(), &model.InfisicalConnection{Host: spec.URL}, spec, namespace)
	require.NoError(t, err)
	require.Equal(t, "infisical-token", result.AccessToken())
	require.Equal(t, "identity-id/"+googleAccount, result.CredentialFingerprint)
}
