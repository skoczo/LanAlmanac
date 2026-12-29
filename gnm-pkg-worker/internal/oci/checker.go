package oci

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

type RegistryAuth struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type CheckUpdatesRequest struct {
	ImageReference     string        `json:"imageReference"`
	CurrentTag         string        `json:"currentTag"`
	CurrentDigest      string        `json:"currentDigest,omitempty"`
	PinPolicy          string        `json:"pinPolicy,omitempty"`
	IncludePrereleases bool          `json:"includePrereleases,omitempty"`
	Auth               *RegistryAuth `json:"auth,omitempty"`
	TrustedCaPems      []string      `json:"trustedCaPems,omitempty"`
}

type CheckUpdatesResponse struct {
	ImageReference  string `json:"imageReference"`
	UpdateAvailable bool   `json:"updateAvailable"`
	UpdateType      string `json:"updateType,omitempty"`
	CurrentTag      string `json:"currentTag"`
	CurrentVersion  string `json:"currentVersion,omitempty"`
	CurrentDigest   string `json:"currentDigest,omitempty"`
	TargetTag       string `json:"targetTag,omitempty"`
	TargetVersion   string `json:"targetVersion,omitempty"`
	TargetDigest    string `json:"targetDigest,omitempty"`
	OciSourceUrl    string `json:"ociSourceUrl,omitempty"`
	Error           string `json:"error,omitempty"`
}

func CheckUpdates(ctx context.Context, req CheckUpdatesRequest) CheckUpdatesResponse {
	resp := CheckUpdatesResponse{
		ImageReference: req.ImageReference,
		CurrentTag:     req.CurrentTag,
		CurrentDigest:  req.CurrentDigest,
	}

	if strings.TrimSpace(req.ImageReference) == "" {
		resp.Error = "imageReference is required"
		return resp
	}

	ref, err := name.ParseReference(req.ImageReference)
	if err != nil {
		resp.Error = fmt.Sprintf("invalid image reference: %v", err)
		return resp
	}

	opts, err := buildRemoteOptions(ctx, req.Auth, req.TrustedCaPems)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}

	currentTag := strings.TrimSpace(req.CurrentTag)
	if currentTag == "" {
		currentTag = ref.Identifier()
		resp.CurrentTag = currentTag
	}

	// 1. Pinned SemVer tag: list repository tags and find highest allowed update
	if _, isSemver := ParseSemver(currentTag); isSemver {
		tags, listErr := remote.List(ref.Context(), opts...)
		if listErr != nil {
			resp.Error = fmt.Sprintf("failed to list tags: %v", listErr)
			return resp
		}
		bestTag, uType, found := SelectBestSemverUpdate(
			currentTag, tags, req.PinPolicy, req.IncludePrereleases,
		)
		if !found {
			return resp
		}

		targetRef := ref.Context().Tag(bestTag)
		targetDigest, targetVersion, ociSource := inspectImageMetadata(targetRef, opts)

		resp.UpdateAvailable = true
		resp.UpdateType = uType
		resp.TargetTag = bestTag
		resp.TargetDigest = targetDigest
		if targetVersion != "" {
			resp.TargetVersion = targetVersion
		} else {
			resp.TargetVersion = strings.TrimPrefix(bestTag, "v")
		}
		resp.CurrentVersion = strings.TrimPrefix(currentTag, "v")
		resp.OciSourceUrl = ociSource
		return resp
	}

	// 2. Floating tag (e.g. latest, 16-alpine): compare remote manifest digest
	desc, err := remote.Head(ref, opts...)
	if err != nil {
		// Some registries disallow HEAD; fallback to Get
		gdesc, gerr := remote.Get(ref, opts...)
		if gerr != nil {
			resp.Error = fmt.Sprintf("failed to fetch remote manifest: %v", gerr)
			return resp
		}
		remoteDigest := gdesc.Digest.String()
		resp.TargetDigest = remoteDigest
		if req.CurrentDigest != "" && !strings.EqualFold(req.CurrentDigest, remoteDigest) {
			_, targetVersion, ociSource := inspectImageMetadata(ref, opts)
			resp.UpdateAvailable = true
			resp.UpdateType = "DIGEST"
			resp.TargetTag = currentTag
			resp.TargetVersion = targetVersion
			resp.OciSourceUrl = ociSource
		}
		return resp
	}

	remoteDigest := desc.Digest.String()
	resp.TargetDigest = remoteDigest
	if req.CurrentDigest != "" && !strings.EqualFold(req.CurrentDigest, remoteDigest) {
		_, targetVersion, ociSource := inspectImageMetadata(ref, opts)
		resp.UpdateAvailable = true
		resp.UpdateType = "DIGEST"
		resp.TargetTag = currentTag
		resp.TargetVersion = targetVersion
		resp.OciSourceUrl = ociSource
	}
	return resp
}

func inspectImageMetadata(ref name.Reference, opts []remote.Option) (digest, version, ociSource string) {
	img, err := remote.Image(ref, opts...)
	if err != nil {
		return "", "", ""
	}
	if d, err := img.Digest(); err == nil {
		digest = d.String()
	}
	cfg, err := img.ConfigFile()
	if err != nil || cfg == nil {
		return digest, "", ""
	}
	labels := cfg.Config.Labels
	if labels != nil {
		version = firstLabel(labels, "org.opencontainers.image.version", "org.label-schema.version")
		ociSource = firstLabel(labels, "org.opencontainers.image.source", "org.label-schema.vcs-url", "org.opencontainers.image.url")
	}
	return digest, version, ociSource
}

func firstLabel(labels map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v
		}
	}
	return ""
}

func buildRemoteOptions(ctx context.Context, auth *RegistryAuth, trustedCaPems []string) ([]remote.Option, error) {
	opts := []remote.Option{remote.WithContext(ctx)}
	if auth != nil && (auth.Username != "" || auth.Password != "") {
		opts = append(opts, remote.WithAuth(&authn.Basic{
			Username: auth.Username,
			Password: auth.Password,
		}))
	} else {
		opts = append(opts, remote.WithAuth(authn.Anonymous))
	}

	rootCAs, err := x509.SystemCertPool()
	if err != nil || rootCAs == nil {
		rootCAs = x509.NewCertPool()
	}
	for _, pemData := range trustedCaPems {
		if strings.TrimSpace(pemData) != "" {
			rootCAs.AppendCertsFromPEM([]byte(pemData))
		}
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		},
	}
	opts = append(opts, remote.WithTransport(transport))
	return opts, nil
}
