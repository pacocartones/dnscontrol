package loopia

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const responseRateLimited = `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><fault><value><struct>
<member><name>faultCode</name><value><int>429</int></value></member>
<member><name>faultString</name><value><string>Rate limit exceeded.</string></value></member>
</struct></value></fault></methodResponse>`

const responseSubdomains = `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><params><param><value><array><data>
<value><string>@</string></value>
<value><string>www</string></value>
</data></array></value></param></params></methodResponse>`

const responseOneARecord = `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><params><param><value><array><data><value><struct>
<member><name>type</name><value><string>A</string></value></member>
<member><name>ttl</name><value><int>300</int></value></member>
<member><name>priority</name><value><int>0</int></value></member>
<member><name>rdata</name><value><string>192.0.2.1</string></value></member>
<member><name>record_id</name><value><int>1</int></value></member>
</struct></value></data></array></value></param></params></methodResponse>`

// limitedAfter answers with the given responses and then with the rate limit fault.
type limitedAfter struct{ responses []string }

func (l *limitedAfter) RoundTrip(req *http.Request) (*http.Response, error) {
	body := responseRateLimited
	if len(l.responses) > 0 {
		body, l.responses = l.responses[0], l.responses[1:]
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

// A rate-limited listing must not look like an empty or a smaller zone.
func TestListingsReturnRateLimitFault(t *testing.T) {
	getZoneRecords := func(t *testing.T, c *APIClient) error {
		dc, err := models.NewDomainConfig(exampleDomain)
		require.NoError(t, err)
		_, err = c.GetZoneRecords(dc)
		return err
	}
	testCases := []struct {
		desc      string
		responses []string
		list      func(t *testing.T, c *APIClient) error
	}{
		{"zones", nil, func(_ *testing.T, c *APIClient) error { _, err := c.ListZones(); return err }},
		{"nameservers", nil, func(_ *testing.T, c *APIClient) error { _, err := c.GetNameservers(exampleDomain); return err }},
		{"subdomains", nil, getZoneRecords},
		{"records of the first subdomain", []string{responseSubdomains}, getZoneRecords},
		{"records of a later subdomain", []string{responseSubdomains, responseOneARecord}, getZoneRecords},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			// The client waits a second between requests; synctest skips the wait.
			synctest.Test(t, func(t *testing.T) {
				c := NewClient("apiuser", "apipassword", "", false, false, false)
				c.HTTPClient.Transport = &limitedAfter{test.responses}
				assert.EqualError(t, test.list(t, c), "RPC Error: (429) Rate limit exceeded.")
			})
		})
	}
}
