package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"cloud.google.com/go/auth/oauth2adapt"
	"cloud.google.com/go/compute/metadata"
	"github.com/Infisical/infisical-issuer/api/v1alpha1"
	"github.com/Infisical/infisical-issuer/internal/model"
	"github.com/Infisical/infisical-issuer/internal/util"
	infisical "github.com/infisical/go-sdk"
	sdkauth "github.com/infisical/go-sdk/packages/api/auth"
	sdkutil "github.com/infisical/go-sdk/packages/util"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	iamcredentials "google.golang.org/api/iamcredentials/v1"
	"google.golang.org/api/option"
	sts "google.golang.org/api/sts/v1"
	googlehttp "google.golang.org/api/transport/http"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	gcpServiceAccountAnnotation = "iam.gke.io/gcp-service-account"
	gcpIDTokenExchangeTimeout   = time.Minute
	gcpAuthLoginPath            = "/api/v1/auth/gcp-auth/login"
	maxLoginErrorLength         = 2048

	gcpIdentityIDRefPath     = ".spec.authentication.gcpIdToken.identityIdRef"
	gcpServiceAccountRefPath = ".spec.authentication.gcpIdToken.serviceAccountRef"
)

type gcpIDTokenAuth struct {
	client              client.Client
	googleClientOptions []option.ClientOption
}

var gkeMetadataClient = metadata.NewClient(&http.Client{
	Timeout: 5 * time.Second,
	Transport: loginResponseLimit{
		transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			IdleConnTimeout: 60 * time.Second,
		},
		service: "Google metadata server",
	},
})

func NewGCPIDTokenAuth(c client.Client) *gcpIDTokenAuth {
	return &gcpIDTokenAuth{client: c}
}

type gcpIdentities struct {
	identityID           string
	serviceAccount       v1alpha1.NamespacedName
	googleServiceAccount string
}

func (i *gcpIdentities) fingerprint() string {
	return i.identityID + "/" + i.googleServiceAccount
}

func (g *gcpIDTokenAuth) loadIdentities(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) (*gcpIdentities, error) {
	cfg := spec.Authentication.GCPIDToken
	if cfg == nil {
		return nil, fmt.Errorf("%w: method is %q but .spec.authentication.gcpIdToken is not set", model.ErrInvalidIssuerSpec, v1alpha1.AuthMethodGCPIDToken)
	}
	if cfg.ServiceAccountRef.Name == "" {
		return nil, fmt.Errorf("%w: %s requires a name", model.ErrInvalidIssuerSpec, gcpServiceAccountRefPath)
	}

	identityID, err := util.ResolveSecretReference(ctx, g.client, cfg.IdentityIDRef, resourceNamespace, gcpIdentityIDRefPath)
	if err != nil {
		return nil, err
	}
	if identityID == "" {
		return nil, fmt.Errorf("%w: %s references an empty value", model.ErrInvalidIssuerSpec, gcpIdentityIDRefPath)
	}

	sa, err := util.ResolveServiceAccountReference(ctx, g.client, cfg.ServiceAccountRef, resourceNamespace, gcpServiceAccountRefPath)
	if err != nil {
		return nil, err
	}
	email := sa.Annotations[gcpServiceAccountAnnotation]
	if email == "" {
		return nil, fmt.Errorf("service account %s/%s has no %q annotation, so there is no Google service account to sign in as", sa.Namespace, sa.Name, gcpServiceAccountAnnotation)
	}
	return &gcpIdentities{
		identityID:           identityID,
		serviceAccount:       v1alpha1.NamespacedName{Name: sa.Name, Namespace: sa.Namespace},
		googleServiceAccount: email,
	}, nil
}

func (g *gcpIDTokenAuth) Validate(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) error {
	_, err := g.loadIdentities(ctx, spec, resourceNamespace)
	return err
}

func (g *gcpIDTokenAuth) Fingerprint(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) (string, error) {
	identities, err := g.loadIdentities(ctx, spec, resourceNamespace)
	if err != nil {
		return "", err
	}
	return identities.fingerprint(), nil
}

func (g *gcpIDTokenAuth) Authenticate(ctx context.Context, conn *model.InfisicalConnection, spec *v1alpha1.IssuerSpec, resourceNamespace string) (*model.AuthenticationResult, error) {
	identities, err := g.loadIdentities(ctx, spec, resourceNamespace)
	if err != nil {
		return nil, err
	}

	address, err := url.Parse(conn.Host)
	if err != nil || address.Hostname() == "" || (address.Scheme != "http" && address.Scheme != "https") {
		return nil, fmt.Errorf("%w: .spec.url must be a valid HTTP or HTTPS address", model.ErrInvalidIssuerSpec)
	}

	tlsConfig, err := util.NewTLSConfig(conn.CaCertificate, nil)
	if err != nil {
		return nil, err
	}

	idToken, err := g.idToken(ctx, identities, resourceNamespace)
	if err != nil {
		return nil, fmt.Errorf("unable to authenticate with GCP ID Token Auth: %w", shortenLoginError(err))
	}

	cred, err := postGCPLogin(ctx, conn.Host, tlsConfig, identities.identityID, idToken)
	if err != nil {
		return nil, fmt.Errorf("unable to authenticate with GCP ID Token Auth: %w", shortenLoginError(err))
	}

	return &model.AuthenticationResult{MachineIdentity: cred, CredentialFingerprint: identities.fingerprint()}, nil
}

func postGCPLogin(ctx context.Context, host string, tlsConfig *tls.Config, identityID, idToken string) (infisical.MachineIdentityCredential, error) {
	return postLogin(ctx, host, tlsConfig, gcpAuthLoginPath, sdkauth.GCPAuthLoginRequest{
		IdentityID: identityID,
		JWT:        idToken,
		// The SDK's logins read this setting themselves.
		OrganizationSlug: os.Getenv(sdkutil.INFISICAL_AUTH_ORGANIZATION_SLUG_ENV_NAME),
	}, sanitizeGCPLoginRequestError)
}

func sanitizeGCPLoginRequestError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("the request to Infisical timed out")
	}
	return errors.New("could not complete the request to Infisical. Check the issuer address and the connection")
}

// shortenLoginError keeps the error within the size limit of a status condition,
// because errors from Google and Infisical can carry a response of any length.
func shortenLoginError(err error) error {
	var tooLarge *loginResponseTooLargeError
	if errors.As(err, &tooLarge) {
		return tooLarge
	}
	msg := err.Error()
	if len(msg) <= maxLoginErrorLength {
		return err
	}
	return errors.New(strings.ToValidUTF8(msg[:maxLoginErrorLength], "") + "...")
}

// idToken makes the same exchange as the GKE metadata server does for a pod that
// runs as the referenced service account.
func (g *gcpIDTokenAuth) idToken(ctx context.Context, identities *gcpIdentities, resourceNamespace string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, gcpIDTokenExchangeTimeout)
	defer cancel()

	identityPool, identityProvider, err := gkeIdentity(ctx)
	if err != nil {
		return "", fmt.Errorf("unable to read the GKE cluster's details from Google's metadata server; this login needs GKE with Workload Identity: %w", err)
	}

	serviceAccountToken, err := util.MintServiceAccountToken(ctx, g.client, identities.serviceAccount, resourceNamespace, gcpServiceAccountRefPath, []string{identityPool})
	if err != nil {
		return "", err
	}

	stsService, err := newGoogleSTSClient(ctx, g.googleClientOptions...)
	if err != nil {
		return "", fmt.Errorf("unable to create the Google STS client: %w", err)
	}
	federatedToken, err := stsService.V1.Token(&sts.GoogleIdentityStsV1ExchangeTokenRequest{
		GrantType:          "urn:ietf:params:oauth:grant-type:token-exchange",
		SubjectTokenType:   "urn:ietf:params:oauth:token-type:jwt",
		RequestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
		SubjectToken:       serviceAccountToken,
		Audience:           fmt.Sprintf("identitynamespace:%s:%s", identityPool, identityProvider),
		Scope:              "https://www.googleapis.com/auth/iam",
	}).Context(ctx).Do()
	if err != nil {
		return "", fmt.Errorf("unable to exchange the token of service account %s/%s with Google, using the workload pool %q of the cluster's project: %w",
			identities.serviceAccount.Namespace, identities.serviceAccount.Name, identityPool, err)
	}
	if federatedToken == nil || strings.TrimSpace(federatedToken.AccessToken) == "" {
		return "", errors.New("the Google STS response has no access token")
	}

	iamService, err := newGoogleIAMCredentialsClient(ctx, federatedToken.AccessToken, g.googleClientOptions...)
	if err != nil {
		return "", fmt.Errorf("unable to create the Google IAM Credentials client: %w", err)
	}
	idToken, err := iamService.Projects.ServiceAccounts.GenerateIdToken("projects/-/serviceAccounts/"+identities.googleServiceAccount,
		&iamcredentials.GenerateIdTokenRequest{
			// Infisical requires its identity ID as the audience.
			Audience: identities.identityID,
			// Infisical matches the email claim against the identity's allowed service accounts.
			IncludeEmail: true,
		}).Context(ctx).Do()
	if err != nil {
		return "", fmt.Errorf("unable to generate an ID token for Google service account %q as service account %s/%s: %w",
			identities.googleServiceAccount, identities.serviceAccount.Namespace, identities.serviceAccount.Name, err)
	}
	if idToken == nil || strings.TrimSpace(idToken.Token) == "" {
		return "", errors.New("the Google IAM Credentials response has no ID token")
	}
	return idToken.Token, nil
}

func newGoogleSTSClient(ctx context.Context, options ...option.ClientOption) (*sts.Service, error) {
	// The STS exchange uses the token in the request body as its only credential.
	client, err := googleLoginHTTPClient(ctx, "Google STS", option.WithoutAuthentication())
	if err != nil {
		return nil, err
	}
	return sts.NewService(ctx, append([]option.ClientOption{client, googleLoginNoLogs}, options...)...)
}

func newGoogleIAMCredentialsClient(ctx context.Context, accessToken string, options ...option.ClientOption) (*iamcredentials.Service, error) {
	credentials := &google.Credentials{TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: accessToken})}
	// Supply the exchanged token to both Google auth implementations so the
	// client can never fall back to application default credentials.
	client, err := googleLoginHTTPClient(ctx, "Google IAM Credentials",
		option.WithAuthCredentials(oauth2adapt.AuthCredentialsFromOauth2Credentials(credentials)),
		option.WithCredentials(credentials),
	)
	if err != nil {
		return nil, err
	}
	return iamcredentials.NewService(ctx, append([]option.ClientOption{client, googleLoginNoLogs}, options...)...)
}

func googleLoginHTTPClient(ctx context.Context, service string, options ...option.ClientOption) (option.ClientOption, error) {
	client, _, err := googlehttp.NewClient(ctx, append(options, googleLoginNoLogs)...)
	if err != nil {
		return nil, err
	}
	client.Transport = loginResponseLimit{transport: client.Transport, service: service}
	return option.WithHTTPClient(client), nil
}

// Google's debug logging can include tokens from the sign-in requests and replies.
var googleLoginNoLogs = option.WithLogger(slog.New(slog.DiscardHandler))

func gkeIdentity(ctx context.Context) (identityPool, identityProvider string, err error) {
	projectID, err := gkeMetadataClient.ProjectIDWithContext(ctx)
	if err != nil {
		return "", "", fmt.Errorf("unable to get the project ID: %w", err)
	}
	location, err := gkeMetadataClient.InstanceAttributeValueWithContext(ctx, "cluster-location")
	if err != nil {
		return "", "", fmt.Errorf("unable to get the cluster location: %w", err)
	}
	name, err := gkeMetadataClient.InstanceAttributeValueWithContext(ctx, "cluster-name")
	if err != nil {
		return "", "", fmt.Errorf("unable to get the cluster name: %w", err)
	}
	return projectID + ".svc.id.goog",
		fmt.Sprintf("https://container.googleapis.com/v1/projects/%s/locations/%s/clusters/%s", projectID, location, name),
		nil
}
