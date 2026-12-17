//go:build with_tailscale

package tailscale

import (
	"context"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func (t *Endpoint) GetTailscaleCertificate(ctx context.Context, domain string, minValidity time.Duration) ([]byte, []byte, error) {
	pair, err := t.certificates.Get(ctx, domain, minValidity)
	if err != nil {
		return nil, nil, E.Cause(err, "tailscale certificate")
	}
	return pair.CertificatePEM, pair.PrivateKeyPEM, nil
}
