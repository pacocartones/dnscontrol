// Command zsweep writes one creds.json per DNS provider, with dummy values.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/DNSControl/dnscontrol/v5/pkg/providers"
	_ "github.com/DNSControl/dnscontrol/v5/pkg/providers/_all"
)

func main() {
	pem, _ := os.ReadFile(os.Args[1])
	for _, d := range providers.AllDefinitions() {
		if !d.Kind.Has(providers.KindDNS) {
			continue
		}
		e := map[string]string{"TYPE": d.TypeName}
		for _, f := range d.CredFields {
			v := "x"
			switch {
			case f.Internal:
				continue
			case f.Multiline:
				v = string(pem)
			case f.Default != "":
				v = f.Default
			case len(f.Choices) > 0:
				v = f.Choices[0]
			case !f.Required && !f.Secret:
				continue
			}
			e[f.Key] = v
		}
		b, _ := json.Marshal(map[string]any{"p": e})
		_ = os.MkdirAll(os.Args[2]+"/"+d.TypeName, 0o755)
		_ = os.WriteFile(os.Args[2]+"/"+d.TypeName+"/creds.json", b, 0o644)
		fmt.Println(d.TypeName)
	}
}
