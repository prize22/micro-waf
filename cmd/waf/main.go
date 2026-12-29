// Command waf is the Micro-WAF entry point.
//
// Stage 1 scope: strict loading and validation of the YAML configuration
// (the default action). The proxy data path — reverse proxying,
// trusted-proxy IP extraction, rate limiting, redacting JSON logging —
// arrives in Stage 3; TLS/ACME wiring and graceful shutdown in Stage 4.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/prize22/micro-waf/internal/config"
)

func main() {
	configPath := flag.String("config", "policies/default.yaml", "path to the WAF YAML configuration")
	serve := flag.Bool("serve", false, "start the proxy data path (not implemented until Stage 3)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "waf: %v\n", err)
		os.Exit(1)
	}

	if *serve {
		fmt.Fprintln(os.Stderr, "waf: -serve is not implemented until Stage 3 (proxy data path)")
		os.Exit(2)
	}

	fmt.Println("waf: configuration OK")
	fmt.Printf("  default mode:    %s\n", cfg.ResolvedDefaultMode())
	fmt.Printf("  trusted proxies: %d CIDR(s)\n", len(cfg.TrustedProxies))
	fmt.Printf("  policies:        %d (%d rule(s))\n", len(cfg.Policies), cfg.RuleCount())
	fmt.Printf("  routes:          %d\n", len(cfg.Routes))
	for i := range cfg.Routes {
		rt := &cfg.Routes[i]
		fmt.Printf("    - host=%-20s prefix=%-6q mode=%-7s upstreams=%d max_body=%d\n",
			rt.Host, rt.PathPrefix, cfg.EffectiveMode(rt), len(rt.Upstreams), rt.EffectiveMaxBodyBytes())
	}
}
