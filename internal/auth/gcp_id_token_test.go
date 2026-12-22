package auth_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	infisicalSdk "github.com/infisical/go-sdk"

	"github.com/Infisical/infisical-issuer/api/v1alpha1"
	"github.com/Infisical/infisical-issuer/internal/auth"
	"github.com/Infisical/infisical-issuer/internal/cache"
	"github.com/Infisical/infisical-issuer/internal/model"
)

var _ = Describe("GCP ID Token Auth", func() {
	const (
		namespace            = "default"
		identityIDSecretName = "gcp-identity-id"
		secretKey            = "identityId"
		serviceAccountName   = "cert-login"
		annotation           = "iam.gke.io/gcp-service-account"
		googleServiceAccount = "issuer@my-project.iam.gserviceaccount.com"
	)

	createServiceAccount := func(annotations map[string]string) *corev1.ServiceAccount {
		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: serviceAccountName, Namespace: namespace, Annotations: annotations}}
		Expect(k8sClient.Create(ctx, sa)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, sa)).To(Succeed()) })
		return sa
	}

	newSpec := func() *v1alpha1.IssuerSpec {
		spec := newIssuerSpec(v1alpha1.AuthMethodGCPIDToken)
		spec.Authentication.GCPIDToken = &v1alpha1.GCPIDTokenAuthConfig{
			IdentityIDRef:     v1alpha1.SecretReference{Name: identityIDSecretName, Namespace: namespace, Key: secretKey},
			ServiceAccountRef: v1alpha1.NamespacedName{Name: serviceAccountName, Namespace: namespace},
		}
		return spec
	}

	validate := func(spec *v1alpha1.IssuerSpec) error {
		return auth.NewGCPIDTokenAuth(k8sClient).Validate(ctx, spec, namespace)
	}

	BeforeEach(func() {
		createSecret(identityIDSecretName, namespace, map[string][]byte{secretKey: []byte("identity-id")})
		DeferCleanup(func() { deleteSecret(identityIDSecretName, namespace) })
	})

	It("should fail when .spec.authentication.gcpIdToken is nil", func() {
		Expect(validate(newIssuerSpec(v1alpha1.AuthMethodGCPIDToken))).To(
			MatchError(ContainSubstring(`method is "gcpIdToken" but .spec.authentication.gcpIdToken is not set`)))
	})

	It("should fail when serviceAccountRef name is empty", func() {
		spec := newSpec()
		spec.Authentication.GCPIDToken.ServiceAccountRef.Name = ""
		Expect(validate(spec)).To(MatchError(ContainSubstring("serviceAccountRef requires a name")))
	})

	It("should fail when the identity id secret does not exist", func() {
		spec := newSpec()
		spec.Authentication.GCPIDToken.IdentityIDRef.Name = "missing-secret"
		Expect(validate(spec)).To(MatchError(ContainSubstring("secret default/missing-secret")))
	})

	It("should fail when the identity id is blank", func() {
		createServiceAccount(map[string]string{annotation: googleServiceAccount})
		deleteSecret(identityIDSecretName, namespace)
		createSecret(identityIDSecretName, namespace, map[string][]byte{secretKey: []byte(" \n")})
		Expect(validate(newSpec())).To(MatchError(ContainSubstring(
			".spec.authentication.gcpIdToken.identityIdRef references an empty value")))
	})

	It("should fail when the service account does not exist", func() {
		Expect(validate(newSpec())).To(MatchError(ContainSubstring("service account default/cert-login")))
	})

	It("should reject a service account in another namespace", func() {
		spec := newSpec()
		spec.Authentication.GCPIDToken.ServiceAccountRef.Namespace = "infisical-system"
		Expect(validate(spec)).To(MatchError(ContainSubstring(
			`.spec.authentication.gcpIdToken.serviceAccountRef references namespace "infisical-system" but must resolve within "default"; cross-namespace references are not allowed`)))
	})

	It("should fail when the service account has no Google link", func() {
		createServiceAccount(nil)
		Expect(validate(newSpec())).To(MatchError(
			`service account default/cert-login has no "iam.gke.io/gcp-service-account" annotation, so there is no Google service account to sign in as`))
	})

	It("should succeed when the service account is linked to a Google service account", func() {
		createServiceAccount(map[string]string{annotation: googleServiceAccount})
		Expect(validate(newSpec())).To(Succeed())
	})

	It("should report an invalid Infisical address without including it in the error", func() {
		createServiceAccount(map[string]string{annotation: googleServiceAccount})
		spec := newSpec()
		spec.URL = "https://user:example%password@infisical.example"

		_, err := auth.NewGCPIDTokenAuth(k8sClient).Authenticate(ctx, &model.InfisicalConnection{Host: spec.URL}, spec, namespace)
		Expect(err).To(MatchError(model.ErrInvalidIssuerSpec))
		Expect(err.Error()).To(HaveSuffix(".spec.url must be a valid HTTP or HTTPS address"))
		Expect(err.Error()).NotTo(ContainSubstring("infisical.example"))
		Expect(err.Error()).NotTo(ContainSubstring("example%password"))
	})

	DescribeTable("should report a long error response from the Google metadata server",
		func(size int, wantErr string) {
			metadataServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(bytes.Repeat([]byte("x"), size))
			}))
			DeferCleanup(metadataServer.Close)
			GinkgoT().Setenv("GCE_METADATA_HOST", metadataServer.Listener.Addr().String())
			createServiceAccount(map[string]string{annotation: googleServiceAccount})

			spec := newSpec()
			_, err := auth.NewGCPIDTokenAuth(k8sClient).Authenticate(ctx, &model.InfisicalConnection{Host: spec.URL}, spec, namespace)
			Expect(err).To(MatchError(MatchRegexp(wantErr)))
			Expect(len(err.Error())).To(BeNumerically("<", 3000))
		},
		// The metadata SDK can cache the project ID after a successful exchange.
		Entry("shortens an error below the response limit", 40000,
			`unable to read the GKE cluster's details from Google's metadata server; this login needs GKE with Workload Identity: unable to get the (project ID|cluster location): compute: Received 403`),
		Entry("names the metadata server when the response exceeds the limit", 80*1024,
			"Google metadata server sign-in response exceeds 64 KiB"),
	)

	DescribeTable("should drop the cached login after a credential changes",
		func(change func(sa *corev1.ServiceAccount)) {
			sa := createServiceAccount(map[string]string{annotation: googleServiceAccount})
			spec := newSpec()
			// Stops the new login before it reaches Google.
			spec.TLS = &v1alpha1.TLSConfig{
				CACertificate: v1alpha1.SecretReference{Name: "missing-ca", Namespace: namespace, Key: "ca.crt"},
			}
			fingerprint, err := auth.NewGCPIDTokenAuth(k8sClient).Fingerprint(ctx, spec, namespace)
			Expect(err).ToNot(HaveOccurred())

			const cachedToken = "cached-token"
			authCache, err := cache.NewAuthCache()
			Expect(err).ToNot(HaveOccurred())
			DeferCleanup(authCache.Cleanup)
			key := cache.ClientCacheKey{Name: "gcp-issuer", Namespace: namespace}
			Expect(authCache.Set(key, &model.AuthenticationResult{
				MachineIdentity:       infisicalSdk.MachineIdentityCredential{AccessToken: cachedToken},
				CredentialFingerprint: fingerprint,
			}, time.Minute)).To(BeTrue())

			resolver := auth.NewResolver(k8sClient, authCache, logr.Discard())
			result, err := resolver.Authenticate(ctx, spec, key, namespace)
			Expect(err).ToNot(HaveOccurred())
			Expect(result.AccessToken()).To(Equal(cachedToken))

			change(sa)

			_, err = resolver.Authenticate(ctx, spec, key, namespace)
			Expect(err).To(MatchError(ContainSubstring("secret default/missing-ca")))
			_, found := authCache.Get(key)
			Expect(found).To(BeFalse())
		},
		Entry("the Google link", func(sa *corev1.ServiceAccount) {
			sa.Annotations[annotation] = "other@my-project.iam.gserviceaccount.com"
			Expect(k8sClient.Update(ctx, sa)).To(Succeed())
		}),
		Entry("the identity id", func(*corev1.ServiceAccount) {
			deleteSecret(identityIDSecretName, namespace)
			createSecret(identityIDSecretName, namespace, map[string][]byte{secretKey: []byte("other-identity-id")})
		}),
	)
})
