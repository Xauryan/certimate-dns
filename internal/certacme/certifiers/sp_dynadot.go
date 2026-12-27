package certifiers

import (
	"fmt"
	"strings"

	"github.com/certimate-go/certimate/internal/domain"
	"github.com/certimate-go/certimate/pkg/core"
	chlgimpl "github.com/certimate-go/certimate/pkg/core/certifier/challengers/dns01/dynadot"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	ACMEDns01Registries.MustRegister(domain.ACMEDns01ProviderTypeDynadot, func(options *ProviderFactoryOptions) (core.ACMEChallenger, error) {
		credentials := domain.AccessConfigForDynadot{}
		if err := xmaps.Populate(options.ProviderAccessConfig, &credentials); err != nil {
			return nil, fmt.Errorf("failed to populate provider access config: %w", err)
		}

		if strings.TrimSpace(credentials.ApiKey) == "" || strings.TrimSpace(credentials.ApiSecret) == "" {
			return nil, fmt.Errorf("Dynadot DNS-01 requires both apiKey and apiSecret for REST v2")
		}

		provider, err := chlgimpl.NewChallenger(&chlgimpl.ChallengerConfig{
			ApiKey:                credentials.ApiKey,
			ApiSecret:             credentials.ApiSecret,
			DnsPropagationTimeout: options.DnsPropagationTimeout,
			DnsTTL:                options.DnsTTL,
		})
		return provider, err
	})
}
