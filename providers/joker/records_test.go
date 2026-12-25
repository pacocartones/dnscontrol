package joker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/printer"
)

func TestParseZoneLine(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "simple A record",
			input:    "www A 0 1.2.3.4 300",
			expected: []string{"www", "A", "0", "1.2.3.4", "300"},
		},
		{
			name:     "root domain A record",
			input:    "@ A 0 127.0.0.1 300",
			expected: []string{"@", "A", "0", "127.0.0.1", "300"},
		},
		{
			name:     "CNAME record",
			input:    "mail CNAME 0 example.com. 300",
			expected: []string{"mail", "CNAME", "0", "example.com.", "300"},
		},
		{
			name:     "NS record for subdomain",
			input:    "sub NS 0 ns1.example.com. 300",
			expected: []string{"sub", "NS", "0", "ns1.example.com.", "300"},
		},
		{
			name:     "NS record multiple nameservers",
			input:    "delegate NS 0 ns.provider.com. 3600",
			expected: []string{"delegate", "NS", "0", "ns.provider.com.", "3600"},
		},
		{
			name:     "MX record with priority",
			input:    "@ MX 10 mail.example.com. 300",
			expected: []string{"@", "MX", "10", "mail.example.com.", "300"},
		},
		{
			name:     "TXT record with quoted content",
			input:    "@ TXT 0 \"v=spf1 include:_spf.google.com ~all\" 300",
			expected: []string{"@", "TXT", "0", "\"v=spf1 include:_spf.google.com ~all\"", "300"},
		},
		{
			name:     "TXT record with spaces in quotes",
			input:    "test TXT 0 \"this has multiple spaces\" 300",
			expected: []string{"test", "TXT", "0", "\"this has multiple spaces\"", "300"},
		},
		{
			name:     "TXT record with escaped quotes",
			input:    "test TXT 0 \"value with \\\"escaped\\\" quotes\" 300",
			expected: []string{"test", "TXT", "0", "\"value with \\\"escaped\\\" quotes\"", "300"},
		},
		{
			name:     "SRV record",
			input:    "_sip._tcp SRV 10/20 sip.example.com:5060 300",
			expected: []string{"_sip._tcp", "SRV", "10/20", "sip.example.com:5060", "300"},
		},
		{
			name:     "CAA record",
			input:    "@ CAA 0 0 issue \"letsencrypt.org\" 303",
			expected: []string{"@", "CAA", "0", "0", "issue", "\"letsencrypt.org\"", "303"},
		},
		{
			name:     "NAPTR record",
			input:    "@ NAPTR 100/50 target.example.com. \"u\" \"sip+E2U\" \"!^.*$!sip:info@example.com!\" 313",
			expected: []string{"@", "NAPTR", "100/50", "target.example.com.", "\"u\"", "\"sip+E2U\"", "\"!^.*$!sip:info@example.com!\"", "313"},
		},
		{
			name:     "multiple consecutive spaces",
			input:    "www    A    0    1.2.3.4    300",
			expected: []string{"www", "A", "0", "1.2.3.4", "300"},
		},
		{
			name:     "tabs and spaces mixed",
			input:    "www\tA\t0\t1.2.3.4\t300",
			expected: []string{"www", "A", "0", "1.2.3.4", "300"},
		},
		{
			name:     "quoted content with tabs and spaces",
			input:    "test TXT 0 \"content\twith\ttabs and   spaces\" 300",
			expected: []string{"test", "TXT", "0", "\"content\twith\ttabs and   spaces\"", "300"},
		},
		{
			name:     "escaped backslash",
			input:    "test TXT 0 \"path\\\\to\\\\file\" 300",
			expected: []string{"test", "TXT", "0", "\"path\\\\to\\\\file\"", "300"},
		},
		{
			name:     "empty quoted content",
			input:    "test TXT 0 \"\" 300",
			expected: []string{"test", "TXT", "0", "\"\"", "300"},
		},
		{
			name:     "AAAA record",
			input:    "www AAAA 0 2001:db8::1 300",
			expected: []string{"www", "AAAA", "0", "2001:db8::1", "300"},
		},
		{
			name:     "subdomain with multiple dots",
			input:    "deep.sub.domain A 0 1.2.3.4 300",
			expected: []string{"deep.sub.domain", "A", "0", "1.2.3.4", "300"},
		},
		{
			name:     "TXT record with special characters",
			input:    "test TXT 0 \"key=value;tag=test\" 300",
			expected: []string{"test", "TXT", "0", "\"key=value;tag=test\"", "300"},
		},
		{
			name:     "short record without TTL",
			input:    "www A 0 1.2.3.4",
			expected: []string{"www", "A", "0", "1.2.3.4"},
		},
		{
			name:     "leading and trailing spaces",
			input:    "  www A 0 1.2.3.4 300  ",
			expected: []string{"www", "A", "0", "1.2.3.4", "300"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseZoneLine(tt.input)
			if !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("parseZoneLine() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestParseZoneLineEdgeCases(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expected    []string
		expectEmpty bool
	}{
		{
			name:        "empty string",
			input:       "",
			expectEmpty: true,
		},
		{
			name:        "only spaces",
			input:       "   ",
			expectEmpty: true,
		},
		{
			name:        "only tabs",
			input:       "\t\t\t",
			expectEmpty: true,
		},
		{
			name:     "single word",
			input:    "word",
			expected: []string{"word"},
		},
		{
			name:     "unmatched quote at start",
			input:    "\"unclosed quote",
			expected: []string{"\"unclosed quote"},
		},
		{
			name:     "unmatched quote at end",
			input:    "unclosed quote\"",
			expected: []string{"unclosed", "quote\""},
		},
		{
			name:     "consecutive quotes",
			input:    "test \"\" \"value\" more",
			expected: []string{"test", "\"\"", "\"value\"", "more"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseZoneLine(tt.input)

			if tt.expectEmpty {
				if len(got) != 0 {
					t.Errorf("parseZoneLine() = %v, expected empty slice", got)
				}
			} else {
				if !reflect.DeepEqual(got, tt.expected) {
					t.Errorf("parseZoneLine() = %v, want %v", got, tt.expected)
				}
			}
		})
	}
}
func TestParseZoneRecords(t *testing.T) {
	api := &jokerProvider{}
	domain := "example.com"

	tests := []struct {
		name      string
		zoneData  string
		wantCount int
		validate  func(t *testing.T, records models.Records)
	}{
		{
			name:      "single A record",
			zoneData:  `www A 0 1.2.3.4 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "A" {
					t.Errorf("Type = %v, want A", records[0].Type)
				}
				if records[0].GetLabelFQDN() != "www.example.com" {
					t.Errorf("Label = %v, want www.example.com", records[0].GetLabelFQDN())
				}
				if records[0].GetRDATA().String() != "1.2.3.4" {
					t.Errorf("Target = %v, want 1.2.3.4", records[0].GetRDATA().String())
				}
				if records[0].TTL != 300 {
					t.Errorf("TTL = %v, want 300", records[0].TTL)
				}
			},
		},
		{
			name:      "root domain A record with @",
			zoneData:  `@ A 0 127.0.0.1 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].GetLabelFQDN() != "example.com" {
					t.Errorf("Label = %v, want example.com", records[0].GetLabelFQDN())
				}
				if records[0].GetRDATA().String() != "127.0.0.1" {
					t.Errorf("Target = %v, want 127.0.0.1", records[0].GetRDATA().String())
				}
			},
		},
		{
			name:      "AAAA record",
			zoneData:  `www AAAA 0 2001:db8::1 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "AAAA" {
					t.Errorf("Type = %v, want AAAA", records[0].Type)
				}
				if records[0].GetRDATA().String() != "2001:db8::1" {
					t.Errorf("Target = %v, want 2001:db8::1", records[0].AsAAAA().Addr.String())
				}
			},
		},
		{
			name:      "CNAME record with FQDN",
			zoneData:  `mail CNAME 0 example.com. 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "CNAME" {
					t.Errorf("Type = %v, want CNAME", records[0].Type)
				}
				if records[0].GetRDATA().String() != "example.com." {
					t.Errorf("Target = %v, want example.com.", records[0].GetRDATA().String())
				}
			},
		},
		{
			name:      "CNAME record without trailing dot",
			zoneData:  `mail CNAME 0 target.example.com 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].GetRDATA().String() != "target.example.com." {
					t.Errorf("Target = %v, want target.example.com.", records[0].GetRDATA().String())
				}
			},
		},
		{
			name:      "NS record",
			zoneData:  `sub NS 0 ns1.example.com. 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "NS" {
					t.Errorf("Type = %v, want NS", records[0].Type)
				}
				if records[0].GetRDATA().String() != "ns1.example.com." {
					t.Errorf("Target = %v, want ns1.example.com.", records[0].GetRDATA().String())
				}
			},
		},
		{
			name:      "MX record",
			zoneData:  `@ MX 10 mail.example.com. 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "MX" {
					t.Errorf("Type = %v, want MX", records[0].Type)
				}
				if records[0].AsMX().Preference != 10 {
					t.Errorf("MxPreference = %v, want 10", records[0].AsMX().Preference)
				}
				if records[0].AsMX().Mx != "mail.example.com." {
					t.Errorf("Target = %v, want mail.example.com.", records[0].AsMX().Mx)
				}
			},
		},
		{
			name:      "TXT record with quoted content",
			zoneData:  `@ TXT 0 "v=spf1 include:_spf.google.com ~all" 301`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "TXT" {
					t.Errorf("Type = %v, want TXT", records[0].Type)
				}
				want := "v=spf1 include:_spf.google.com ~all"
				if records[0].GetTargetTXTJoined() != want {
					t.Errorf("Target = %v, want %v", records[0].GetTargetTXTJoined(), want)
				}
				wantTTL := uint32(301)
				if records[0].TTL != wantTTL {
					t.Errorf("TTL = %v, want %d", records[0].TTL, wantTTL)
				}
			},
		},
		{
			name:      "TXT record with escaped quotes",
			zoneData:  `test TXT 0 "value with \\\"escaped\\\" quotes" 399`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				want := "value with \\\"escaped\\\" quotes"
				if records[0].GetTargetTXTJoined() != want {
					t.Errorf("Target = %v, want %v", records[0].GetTargetTXTJoined(), want)
				}
			},
		},
		{
			name:      "TXT record with escaped backslashes",
			zoneData:  `test TXT 0 "path\\\\to\\\\file" 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				want := "path\\\\to\\\\file"
				if records[0].GetTargetTXTJoined() != want {
					t.Errorf("Target = %v, want %v", records[0].GetTargetTXTJoined(), want)
				}
			},
		},
		{
			name:      "SRV record",
			zoneData:  `_sip._tcp SRV 10/20 sip.example.com:5060 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "SRV" {
					t.Errorf("Type = %v, want SRV", records[0].Type)
				}
				if records[0].AsSRV().Priority != 10 {
					t.Errorf("SrvPriority = %v, want 10", records[0].AsSRV().Priority)
				}
				if records[0].AsSRV().Weight != 20 {
					t.Errorf("SrvWeight = %v, want 20", records[0].AsSRV().Weight)
				}
				if records[0].AsSRV().Port != 5060 {
					t.Errorf("SrvPort = %v, want 5060", records[0].AsSRV().Port)
				}
				if records[0].AsSRV().Target != "sip.example.com." {
					t.Errorf("Target = %v, want sip.example.com.", records[0].AsSRV().Target)
				}
			},
		},
		{
			name:      "CAA record",
			zoneData:  `@ CAA 0 issue "letsencrypt.org" 303`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "CAA" {
					t.Errorf("Type = %v, want CAA", records[0].Type)
				}
				if records[0].AsCAA().Flag != 0 {
					t.Errorf("CaaFlag = %v, want 0", records[0].AsCAA().Flag)
				}
				if records[0].AsCAA().Tag != "issue" {
					t.Errorf("CaaTag = %v, want issue", records[0].AsCAA().Tag)
				}
				if records[0].AsCAA().Value != "letsencrypt.org" {
					t.Errorf("Target = %v, want letsencrypt.org", records[0].AsCAA().Value)
				}
				if records[0].TTL != 303 {
					t.Errorf("TTL = %v, want 303", records[0].TTL)
				}
			},
		},
		{
			name:      "NAPTR record",
			zoneData:  `@ NAPTR 100/50 target.example.com. 315 0 0 "u" "sip+E2U" "!^.*$!sip:info@example.com!"`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "NAPTR" {
					t.Errorf("Type = %v, want NAPTR", records[0].Type)
				}
				if records[0].AsNAPTR().Order != 100 {
					t.Errorf("NaptrOrder = %v, want 100", records[0].AsNAPTR().Order)
				}
				if records[0].AsNAPTR().Preference != 50 {
					t.Errorf("NaptrPreference = %v, want 50", records[0].AsNAPTR().Preference)
				}
				if records[0].AsNAPTR().Flags != "u" {
					t.Errorf("NaptrFlags = %v, want u", records[0].AsNAPTR().Flags)
				}
				if records[0].AsNAPTR().Service != "sip+E2U" {
					t.Errorf("NaptrService = %v, want sip+E2U", records[0].AsNAPTR().Service)
				}
				if records[0].AsNAPTR().Regexp != "!^.*$!sip:info@example.com!" {
					t.Errorf("NaptrRegexp = %v, want !^.*$!sip:info@example.com!", records[0].AsNAPTR().Regexp)
				}
				if records[0].AsNAPTR().Replacement != "target.example.com." {
					t.Errorf("NaptrReplacement = %v, want target.example.com.", records[0].AsNAPTR().Replacement)
				}
				if records[0].TTL != 315 {
					t.Errorf("TTL = %v, want 315", records[0].TTL)
				}
			},
		},
		{
			name: "multiple records",
			zoneData: `www A 0 1.2.3.4 300
mail CNAME 0 example.com. 300
@ MX 10 mail.example.com. 300`,
			wantCount: 3,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "A" {
					t.Errorf("First record type = %v, want A", records[0].Type)
				}
				if records[1].Type != "CNAME" {
					t.Errorf("Second record type = %v, want CNAME", records[1].Type)
				}
				if records[2].Type != "MX" {
					t.Errorf("Third record type = %v, want MX", records[2].Type)
				}
			},
		},
		{
			name: "skip comments and directives",
			zoneData: `# This is a comment
$ORIGIN example.com.
www A 0 1.2.3.4 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].Type != "A" {
					t.Errorf("Type = %v, want A", records[0].Type)
				}
			},
		},
		{
			name: "skip empty lines",
			zoneData: `www A 0 1.2.3.4 300

mail CNAME 0 example.com. 300`,
			wantCount: 2,
			validate: func(t *testing.T, records models.Records) {
				if len(records) != 2 {
					t.Errorf("Record count = %v, want 2", len(records))
				}
			},
		},
		{
			name: "skip malformed lines",
			zoneData: `www A 0
valid A 0 1.2.3.4 300`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].GetLabelFQDN() != "valid.example.com" {
					t.Errorf("Label = %v, want valid.example.com", records[0].GetLabelFQDN())
				}
			},
		},
		{
			name:      "default TTL when missing",
			zoneData:  `www A 0 1.2.3.4`,
			wantCount: 1,
			validate: func(t *testing.T, records models.Records) {
				if records[0].TTL != 300 {
					t.Errorf("TTL = %v, want 300", records[0].TTL)
				}
			},
		},
		{
			name: "skip unsupported record types",
			zoneData: `www A 0 1.2.3.4 300
test UNKNOWN 0 value 300
mail CNAME 0 example.com. 300`,
			wantCount: 2,
			validate: func(t *testing.T, records models.Records) {
				if len(records) != 2 {
					t.Errorf("Record count = %v, want 2", len(records))
				}
			},
		},
		{
			name:      "empty zone data",
			zoneData:  "",
			wantCount: 0,
			validate:  func(t *testing.T, records models.Records) {},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			records, err := api.parseZoneRecords(domain, tt.zoneData)
			if err != nil {
				t.Fatalf("parseZoneRecords() error = %v", err)
			}
			if len(records) != tt.wantCount {
				t.Errorf("parseZoneRecords() returned %d records, want %d", len(records), tt.wantCount)
			}
			if tt.validate != nil {
				tt.validate(t, records)
			}
		})
	}
}

// TestPushKeepsUnmanagedLines reads a zone, compares it with the desired records, and
// checks the zone that is sent back.
func TestPushKeepsUnmanagedLines(t *testing.T) {
	const unmanaged = `$dyndns=yes:user:secret
blog URL 0 http://example.net/ 60
shop FRAME 0 http://example.net/ 60 0 0 "" "" "My shop" ""
info MAILFW 0 me@example.net 60 0 0 1
home DYNA 0 192.0.2.7 300
_443._tcp TLSA 0 "3 1 1 aabb" 300`

	type want struct {
		zone     string   // What is sent.
		deleted  []string // What the correction announces for the unmanaged lines.
		warnings int
	}
	tests := []struct {
		name    string
		zone    string
		desired [][2]string // Label and type; the values don't matter here.
		want    want
	}{
		{
			name:    "a new record elsewhere",
			zone:    "# a comment\n\nwww A 0 192.0.2.1 300\n" + unmanaged,
			desired: [][2]string{{"www", "A"}, {"new", "A"}},
			want:    want{zone: unmanaged + "\nwww A 0 192.0.2.1 300\nnew A 0 192.0.2.1 300"},
		},
		{
			name:    "the last managed record is removed",
			zone:    "www A 0 192.0.2.1 300\n" + unmanaged,
			desired: nil,
			want:    want{zone: unmanaged},
		},
		{
			name:    "a line that can't be converted",
			zone:    "www A 0 192.0.2.1 300\nbad A 0 none 300\nshort A\njunk",
			desired: [][2]string{{"new", "A"}},
			want:    want{zone: "bad A 0 none 300\nshort A\njunk\nnew A 0 192.0.2.1 300", warnings: 3},
		},
		{
			name:    "a record replaces a line of its type that can't be converted",
			zone:    "bad A 0 none 300",
			desired: [][2]string{{"bad", "A"}},
			want:    want{zone: "bad A 0 192.0.2.1 300", deleted: []string{"- DELETE bad A 0 none 300 (replaced by A)"}, warnings: 1},
		},
		{
			name:    "an address replaces a forward and a dynamic address",
			zone:    "www A 0 192.0.2.1 300\nblog TXT 0 \"text\" 300\nBlog URL 0 http://example.net/ 60\nhome DYNA 0 192.0.2.7 300",
			desired: [][2]string{{"www", "A"}, {"blog", "TXT"}, {"blog", "A"}, {"home", "A"}},
			want: want{
				zone:    "www A 0 192.0.2.1 300\nblog TXT 0 \"text\" 300\nblog A 0 192.0.2.1 300\nhome A 0 192.0.2.1 300",
				deleted: []string{"- DELETE Blog URL 0 http://example.net/ 60 (replaced by A)", "- DELETE home DYNA 0 192.0.2.7 300 (replaced by A)"},
			},
		},
		{
			name:    "an IPv6 address replaces a frame, an alias and a dynamic IPv6 address",
			zone:    "shop FRAME 0 http://example.net/ 60\n@ ALIAS 0 example.net. 300\nhome DYNAAAA 0 2001:db8::7 300",
			desired: [][2]string{{"shop", "AAAA"}, {"@", "AAAA"}, {"home", "AAAA"}},
			want: want{
				zone: "shop AAAA 0 2001:db8::1 300\n@ AAAA 0 2001:db8::1 300\nhome AAAA 0 2001:db8::1 300",
				deleted: []string{
					"- DELETE shop FRAME 0 http://example.net/ 60 (replaced by AAAA)",
					"- DELETE @ ALIAS 0 example.net. 300 (replaced by AAAA)",
					"- DELETE home DYNAAAA 0 2001:db8::7 300 (replaced by AAAA)",
				},
			},
		},
		{
			name:    "a CNAME and a delegation replace what is at the name",
			zone:    "home DYNA 0 192.0.2.7 300\nshop URL 0 http://example.net/ 60\nshop A 0 192.0.2.1 300",
			desired: [][2]string{{"home", "CNAME"}, {"shop", "NS"}},
			want: want{
				zone: "home CNAME 0 target.example.net. 300\nshop NS 0 ns1.example.net. 300",
				deleted: []string{
					"- DELETE home DYNA 0 192.0.2.7 300 (replaced by CNAME)",
					"- DELETE shop URL 0 http://example.net/ 60 (replaced by NS)",
				},
			},
		},
		{
			name:    "the other address family shares the name with a dynamic address",
			zone:    "home DYNA 0 192.0.2.7 300",
			desired: [][2]string{{"home", "AAAA"}},
			want:    want{zone: "home DYNA 0 192.0.2.7 300\nhome AAAA 0 2001:db8::1 300"},
		},
		{
			name:    "a CNAME replaces a forward, not a mailbox",
			zone:    "info URL 0 http://example.net/ 60\ninfo MAILFW 0 me@example.net 60 0 0 1",
			desired: [][2]string{{"info", "CNAME"}},
			want: want{
				zone:    "info MAILFW 0 me@example.net 60 0 0 1\ninfo CNAME 0 target.example.net. 300",
				deleted: []string{"- DELETE info URL 0 http://example.net/ 60 (replaced by CNAME)"},
			},
		},
		{
			name:    "the first MX of the domain replaces the mail forwards",
			zone:    "info MAILFW 0 me@example.net 60 0 0 1\n* MAILFW 0 all@example.net 60 0 0 1",
			desired: [][2]string{{"@", "MX"}},
			want: want{
				zone: "@ MX 10 mail.example.net. 300",
				deleted: []string{
					"- DELETE info MAILFW 0 me@example.net 60 0 0 1 (replaced by MX)",
					"- DELETE * MAILFW 0 all@example.net 60 0 0 1 (replaced by MX)",
				},
			},
		},
		{
			name:    "an MX of another name, and other records of the domain, leave the mail forwards",
			zone:    "info MAILFW 0 me@example.net 60 0 0 1",
			desired: [][2]string{{"info", "MX"}, {"info", "NS"}, {"@", "A"}},
			want:    want{zone: "info MAILFW 0 me@example.net 60 0 0 1\ninfo MX 10 mail.example.net. 300\ninfo NS 0 ns1.example.net. 300\n@ A 0 192.0.2.1 300"},
		},
		{
			name:    "an MX that already shares the domain with a mail forward",
			zone:    "info MAILFW 0 me@example.net 60 0 0 1\n@ MX 10 mail.example.net. 300",
			desired: [][2]string{{"@", "MX"}, {"new", "A"}},
			want:    want{zone: "info MAILFW 0 me@example.net 60 0 0 1\n@ MX 10 mail.example.net. 300\nnew A 0 192.0.2.1 300"},
		},
		{
			name:    "a TXT shares the name with a forward",
			zone:    "@ URL 0 http://example.net/ 60",
			desired: [][2]string{{"@", "TXT"}},
			want:    want{zone: "@ URL 0 http://example.net/ 60\n@ TXT 0 \"text\" 300"},
		},
		{
			name:    "the nameservers of the zone share the name with a forward",
			zone:    "@ URL 0 http://example.net/ 60",
			desired: [][2]string{{"@", "NS"}},
			want:    want{zone: "@ URL 0 http://example.net/ 60\n@ NS 0 ns1.example.net. 300"},
		},
		{
			name:    "a record that already shares the name with a line",
			zone:    "@ URL 0 http://example.net/ 60\n@ A 0 192.0.2.1 300",
			desired: [][2]string{{"@", "A"}, {"@", "AAAA"}},
			want:    want{zone: "@ URL 0 http://example.net/ 60\n@ A 0 192.0.2.1 300\n@ AAAA 0 2001:db8::1 300"},
		},
	}
	values := map[string][]any{
		"A": {"192.0.2.1"}, "AAAA": {"2001:db8::1"}, "CNAME": {"target.example.net."},
		"MX": {10, "mail.example.net."}, "NS": {"ns1.example.net."}, "TXT": {"text"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sent := ""
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/dns-zone-put" {
					sent = r.FormValue("zone")
				}
				zone := tt.zone
				if r.FormValue("domain") != "example.com" {
					zone = "other URL 0 http://example.net/ 60"
				}
				fmt.Fprintf(w, "Status-Code: 0\n\n%s\n", zone)
			}))
			defer server.Close()
			api := &jokerProvider{apiURL: server.URL + "/", httpClient: server.Client()}

			var printed strings.Builder
			oldWriter := printer.DefaultPrinter.Writer
			printer.DefaultPrinter.Writer = &printed
			defer func() { printer.DefaultPrinter.Writer = oldWriter }()

			dc, err := models.NewDomainConfig("example.com")
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range tt.desired {
				rc, err := dc.NewRecordConfig(d[0], 300, d[1], values[d[1]]...)
				if err != nil {
					t.Fatal(err)
				}
				dc.Records = append(dc.Records, rc)
			}

			existing, err := api.GetZoneRecords(dc)
			if err != nil {
				t.Fatal(err)
			}
			other, err := models.NewDomainConfig("example.org")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := api.GetZoneRecords(other); err != nil { // Its lines must not go to example.com.
				t.Fatal(err)
			}
			corrections, _, err := api.GetZoneRecordsCorrections(dc, existing)
			if err != nil {
				t.Fatal(err)
			}
			if len(corrections) != 1 {
				t.Fatalf("got %d corrections, want 1", len(corrections))
			}
			if err := corrections[0].F(); err != nil {
				t.Fatal(err)
			}

			if sent != tt.want.zone {
				t.Errorf("sent zone:\n%s\nwant:\n%s", sent, tt.want.zone)
			}
			if out := printed.String(); strings.Count(out, "WARNING") != tt.want.warnings || strings.Contains(out, "secret") {
				t.Errorf("printed %q, want %d warnings and no password", out, tt.want.warnings)
			}
			var deleted []string
			for msg := range strings.Lines(corrections[0].Msg) {
				if strings.Contains(msg, "(replaced by ") {
					deleted = append(deleted, strings.TrimSpace(msg))
				}
			}
			if !reflect.DeepEqual(deleted, tt.want.deleted) {
				t.Errorf("deleted = %q, want %q", deleted, tt.want.deleted)
			}
		})
	}
}
