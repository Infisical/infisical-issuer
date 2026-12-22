package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Infisical/infisical-issuer/api/v1alpha1"
	"github.com/Infisical/infisical-issuer/internal/cache"
	"github.com/Infisical/infisical-issuer/internal/model"
	"github.com/Infisical/infisical-issuer/internal/util"
	"github.com/go-logr/logr"
	"github.com/go-resty/resty/v2"
	infisical "github.com/infisical/go-sdk"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type Strategy interface {
	Validate(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) error
	Authenticate(ctx context.Context, conn *model.InfisicalConnection, spec *v1alpha1.IssuerSpec, resourceNamespace string) (*model.AuthenticationResult, error)
}

// Implemented by strategies whose credential can rotate underneath a cached token.
type credentialFingerprinter interface {
	Fingerprint(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) (string, error)
}

const (
	cacheTTLFraction = 0.7
	loginTimeout     = 30 * time.Second
)

type Resolver struct {
	client     client.Client
	cache      *cache.AuthCache
	logger     logr.Logger
	strategies map[v1alpha1.AuthMethod]Strategy
}

func NewResolver(c client.Client, authCache *cache.AuthCache, logger logr.Logger) *Resolver {
	r := &Resolver{
		client:     c,
		cache:      authCache,
		logger:     logger.WithName("auth"),
		strategies: map[v1alpha1.AuthMethod]Strategy{},
	}
	r.strategies[v1alpha1.AuthMethodUniversal] = NewUniversalAuth(c)
	r.strategies[v1alpha1.AuthMethodKubernetes] = NewKubernetesAuth(c)
	r.strategies[v1alpha1.AuthMethodTLSCert] = NewTLSCertAuth(c)
	r.strategies[v1alpha1.AuthMethodGCPIDToken] = NewGCPIDTokenAuth(c)
	return r
}

// NewResolverForTesting injects fake strategies; the external test package
// cannot reach the unexported fields otherwise.
func NewResolverForTesting(authCache *cache.AuthCache, strategies map[v1alpha1.AuthMethod]Strategy) *Resolver {
	return &Resolver{
		cache:      authCache,
		logger:     logr.Discard(),
		strategies: strategies,
	}
}

func (r *Resolver) strategy(method v1alpha1.AuthMethod) (Strategy, error) {
	s, ok := r.strategies[method]
	if !ok {
		return nil, fmt.Errorf("%w: %q", model.ErrUnsupportedAuthMethod, method)
	}
	return s, nil
}

func (r *Resolver) Validate(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) error {
	s, err := r.strategy(spec.Authentication.Method)
	if err != nil {
		return err
	}
	return s.Validate(ctx, spec, resourceNamespace)
}

func (r *Resolver) Authenticate(ctx context.Context, spec *v1alpha1.IssuerSpec, key cache.ClientCacheKey, resourceNamespace string) (*model.AuthenticationResult, error) {
	s, err := r.strategy(spec.Authentication.Method)
	if err != nil {
		return nil, err
	}

	if cached, found := r.cache.Get(key); found {
		fresh, err := r.cachedCredentialIsCurrent(ctx, s, cached, spec, resourceNamespace)
		if err != nil {
			return nil, err
		}
		if fresh {
			r.logger.V(1).Info("reusing cached authentication", "issuer", key.String())
			return cached, nil
		}
		r.logger.Info("credential changed since last login, re-authenticating", "issuer", key.String())
		r.cache.Delete(key)
	}

	conn, err := r.Connection(ctx, spec, resourceNamespace)
	if err != nil {
		return nil, err
	}

	result, err := s.Authenticate(ctx, conn, spec, resourceNamespace)
	if err != nil {
		return nil, err
	}

	// Cache for 70% of the token lifetime. A non-positive lifetime is not cached,
	// so we re-authenticate next time rather than cache it forever.
	if expiresIn := result.MachineIdentity.ExpiresIn; expiresIn <= 0 {
		r.logger.V(1).Info("authenticated with Infisical; token reported no positive lifetime, not caching", "issuer", key.String(), "method", spec.Authentication.Method)
	} else {
		ttl := time.Duration(float64(expiresIn)*cacheTTLFraction) * time.Second
		if r.cache.Set(key, result, ttl) {
			r.logger.V(1).Info("authenticated with Infisical, cached credentials", "issuer", key.String(), "method", spec.Authentication.Method, "ttl", ttl)
		} else {
			r.logger.V(1).Info("authenticated with Infisical; token lifetime below cache threshold, not caching", "issuer", key.String(), "method", spec.Authentication.Method, "ttl", ttl)
		}
	}

	return result, nil
}

func (r *Resolver) cachedCredentialIsCurrent(ctx context.Context, s Strategy, cached *model.AuthenticationResult, spec *v1alpha1.IssuerSpec, resourceNamespace string) (bool, error) {
	f, ok := s.(credentialFingerprinter)
	if !ok {
		return true, nil
	}
	current, err := f.Fingerprint(ctx, spec, resourceNamespace)
	if err != nil {
		return false, err
	}
	return current == cached.CredentialFingerprint, nil
}

func (r *Resolver) Invalidate(key cache.ClientCacheKey) {
	r.cache.Delete(key)
}

func (r *Resolver) Connection(ctx context.Context, spec *v1alpha1.IssuerSpec, resourceNamespace string) (*model.InfisicalConnection, error) {
	conn := &model.InfisicalConnection{Host: spec.URL}
	if spec.TLS != nil {
		caCert, err := util.ResolveSecretReference(ctx, r.client, spec.TLS.CACertificate, resourceNamespace, ".spec.tls.caCertificate")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(caCert) == "" {
			return nil, fmt.Errorf("%w: .spec.tls.caCertificate references an empty value", model.ErrInvalidIssuerSpec)
		}
		conn.CaCertificate = caCert
	}
	return conn, nil
}

func newSDKClient(ctx context.Context, conn *model.InfisicalConnection) infisical.InfisicalClientInterface {
	return infisical.NewInfisicalClient(ctx, infisical.Config{
		SiteUrl:          conn.Host,
		CaCertificate:    conn.CaCertificate,
		AutoTokenRefresh: infisical.BoolPtr(false),
	})
}

// postLogin sends a login request that ends on a timeout or when ctx is done,
// which the SDK's logins do not support. sanitizeRequestError can replace errors
// from sending the request or reading the response before they reach callers.
func postLogin(ctx context.Context, host string, tlsConfig *tls.Config, path string, body any, sanitizeRequestError func(error) error) (infisical.MachineIdentityCredential, error) {
	var cred infisical.MachineIdentityCredential
	loginClient := resty.New().SetTimeout(loginTimeout).SetTLSClientConfig(tlsConfig)
	loginClient.SetTransport(loginResponseLimit{transport: loginClient.GetClient().Transport, service: "Infisical"})
	res, err := loginClient.
		R().
		SetContext(ctx).
		SetBody(body).
		SetResult(&cred).
		Post(strings.TrimRight(host, "/") + path)
	if err != nil {
		var tooLarge *loginResponseTooLargeError
		if errors.As(err, &tooLarge) {
			return cred, tooLarge
		}
		if sanitizeRequestError != nil {
			err = sanitizeRequestError(err)
		}
		return cred, err
	}
	if res.IsError() {
		return cred, errors.New(util.DescribeErrorResponse(res))
	}
	if cred.AccessToken == "" {
		return cred, errors.New("Infisical login returned no access token; check that the issuer URL points at the Infisical API")
	}
	return cred, nil
}
