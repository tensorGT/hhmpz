package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksResponse struct {
	Keys []jwk `json:"keys"`
}

// JWKSProvider fetches and caches public keys from a BetterAuth JWKS endpoint.
type JWKSProvider struct {
	url    string
	client *http.Client

	refreshMu sync.Mutex
	mu        sync.RWMutex
	keys      map[string]any
	fetchedAt time.Time
}

func NewJWKSProvider(jwksURL string) *JWKSProvider {
	return &JWKSProvider{
		url:    jwksURL,
		client: &http.Client{Timeout: 5 * time.Second},
		keys:   make(map[string]any),
	}
}

func (p *JWKSProvider) GetKey(kid string) (any, error) {
	p.mu.RLock()
	k, ok := p.keys[kid]
	stale := time.Since(p.fetchedAt) > 5*time.Minute
	p.mu.RUnlock()

	if ok && !stale {
		return k, nil
	}
	if err := p.refresh(); err != nil {
		if ok {
			return k, nil
		}
		return nil, err
	}

	p.mu.RLock()
	k, ok = p.keys[kid]
	p.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("jwk kid %q not found", kid)
	}
	return k, nil
}

func (p *JWKSProvider) refresh() error {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	p.mu.RLock()
	fresh := time.Since(p.fetchedAt) <= 5*time.Minute && len(p.keys) > 0
	p.mu.RUnlock()
	if fresh {
		return nil
	}

	resp, err := p.client.Get(p.url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint returned %d", resp.StatusCode)
	}

	var doc jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return err
	}

	parsed := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		pub, err := parseJWK(k)
		if err == nil && k.Kid != "" {
			parsed[k.Kid] = pub
		}
	}

	p.mu.Lock()
	p.keys = parsed
	p.fetchedAt = time.Now()
	p.mu.Unlock()
	return nil
}

func parseJWK(k jwk) (any, error) {
	switch k.Kty {
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("unsupported OKP curve")
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("invalid ed25519 key")
		}
		return ed25519.PublicKey(raw), nil

	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 + int(b)
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: e,
		}, nil

	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, errors.New("unsupported EC curve")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil
	}
	return nil, fmt.Errorf("unsupported kty %q", k.Kty)
}
