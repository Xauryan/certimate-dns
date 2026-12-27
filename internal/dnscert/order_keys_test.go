package dnscert

import (
	"slices"
	"strings"
	"testing"
)

func TestProviderKeyPolicy(t *testing.T) {
	for _, tc := range []struct{ provider, supported, rsa, ecc string }{
		{"aliyun", "RSA2048 RSA3072 RSA4096 EC256", "RSA3072", "EC256"},
		{"ucloud", "RSA2048 RSA3072 EC256 EC384", "RSA3072", "EC384"},
		{"tencentcloud", "RSA2048 EC256", "RSA2048", "EC256"},
		{"volcengine", "RSA2048 EC256", "RSA2048", "EC256"},
		{"unknown", "", "", ""},
	} {
		if !slices.Equal(SupportedKeyAlgorithms(tc.provider), strings.Fields(tc.supported)) ||
			DefaultKeyAlgorithm(tc.provider, "RSA") != tc.rsa || DefaultKeyAlgorithm(tc.provider, "ECC") != tc.ecc ||
			DefaultKeyAlgorithm(tc.provider, "invalid") != "" {
			t.Errorf("incorrect key policy for %s", tc.provider)
		}
	}
}

func TestDraftSavesProviderDefaultWithoutContactingIssuer(t *testing.T) {
	f := setupRenewal(t)
	req := OrderRequest{Domain: "order.example.test", Email: "operator@example.test"}
	order, err := f.s.Draft(t.Context(), f.app, f.original.AccessID, req)
	if err != nil || order.Algorithm != "RSA2048" || !strings.Contains(order.RequestJSON, `"algorithm":"RSA2048"`) || f.issuer.calls != 0 {
		t.Fatalf("default draft algorithm = %s, err = %v", order.Algorithm, err)
	}
}
