package namecheap

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/DNSControl/dnscontrol/v5/models"
	nc "github.com/willpower232/go-namecheap"
)

func TestListZonesPaginates(t *testing.T) {
	requests := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm() error = %v", err)
		}
		requests = append(requests, r.Form.Get("Page"))

		want := url.Values{
			"ApiUser":  []string{"api-user"},
			"ApiKey":   []string{"api-key"},
			"UserName": []string{"api-user"},
			"ClientIp": []string{"127.0.0.1"},
			"Command":  []string{"namecheap.domains.getList"},
			"PageSize": []string{"100"},
		}

		for key, values := range want {
			if got := r.Form[key]; !reflect.DeepEqual(got, values) {
				t.Fatalf("form[%q] = %v, want %v", key, got, values)
			}
		}

		page := r.Form.Get("Page")
		switch page {
		case "1":
			fmt.Fprint(w, `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.getList">
    <DomainGetListResult>
      <Domain ID="1" Name="alpha.example" User="api-user" Created="11/04/2014" Expires="11/04/2015" IsExpired="false" IsLocked="false" AutoRenew="false" WhoisGuard="ENABLED" />
      <Domain ID="2" Name="beta.example" User="api-user" Created="11/04/2014" Expires="11/04/2015" IsExpired="false" IsLocked="false" AutoRenew="false" WhoisGuard="ENABLED" />
    </DomainGetListResult>
    <Paging>
      <TotalItems>3</TotalItems>
      <CurrentPage>1</CurrentPage>
      <PageSize>2</PageSize>
    </Paging>
  </CommandResponse>
</ApiResponse>`)
		case "2":
			fmt.Fprint(w, `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.getList">
    <DomainGetListResult>
      <Domain ID="3" Name="gamma.example" User="api-user" Created="11/04/2014" Expires="11/04/2015" IsExpired="false" IsLocked="false" AutoRenew="false" WhoisGuard="ENABLED" />
    </DomainGetListResult>
    <Paging>
      <TotalItems>3</TotalItems>
      <CurrentPage>2</CurrentPage>
      <PageSize>2</PageSize>
    </Paging>
  </CommandResponse>
</ApiResponse>`)
		default:
			t.Fatalf("unexpected page %q", page)
		}
	}))
	defer server.Close()

	provider := &namecheapProvider{
		client: nc.NewClient("api-user", "api-key", "api-user"),
	}
	provider.client.BaseURL = server.URL

	zones, err := provider.ListZones()
	if err != nil {
		t.Fatalf("ListZones() error = %v", err)
	}

	wantZones := []string{"alpha.example", "beta.example", "gamma.example"}
	if !reflect.DeepEqual(zones, wantZones) {
		t.Fatalf("ListZones() = %v, want %v", zones, wantZones)
	}

	wantRequests := []string{"1", "2"}
	if !reflect.DeepEqual(requests, wantRequests) {
		t.Fatalf("pages requested = %v, want %v", requests, wantRequests)
	}
}

func TestToNativeLongTXT(t *testing.T) {
	dc := models.MustNewDomainConfig("example.com")
	rc, err := dc.NewRecordConfig("long", 300, "TXT", strings.Repeat("a", 300))
	if err != nil {
		t.Fatal(err)
	}

	recs, _ := toNative(models.Records{rc})
	if got := recs[0].Address; got != strings.Repeat("a", 300) {
		t.Errorf("address = %q, want the joined value", got)
	}
}

// fakeZone answers the four DNS commands for example.com.
type fakeZone struct {
	hosts, srv []string // the XML of each record
	sent       []string // the records of the last push, in a readable form
	refuse     bool     // setHosts changes nothing and answers IsSuccess="false"
}

func (z *fakeZone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if zone := r.Form.Get("SLD") + "." + r.Form.Get("TLD"); zone != "example.com" {
		http.Error(w, "unexpected zone "+zone, http.StatusBadRequest)
		return
	}
	get := func(name string, i int) string { return r.Form.Get(fmt.Sprint(name, i)) }
	var result string
	switch command := r.Form.Get("Command"); command {
	case "namecheap.domains.dns.getHosts":
		result = `<DomainDNSGetHostsResult Domain="example.com" IsUsingOurDNS="true">` + strings.Join(z.hosts, "") + `</DomainDNSGetHostsResult>`
	case "namecheap.domains.dns.getsrvrecords":
		if len(z.srv) != 0 {
			result = "<Result>" + strings.Join(z.srv, "") + "</Result>"
		}
	case "namecheap.domains.dns.setHosts":
		if z.refuse {
			result = `<DomainDNSSetHostsResult Domain="example.com" IsSuccess="false" />`
			break
		}
		for i := 1; r.Form.Has(fmt.Sprint("HostName", i)); i++ {
			z.sent = append(z.sent, strings.TrimSpace(strings.Join([]string{
				get("HostName", i), get("RecordType", i), get("TTL", i), get("Address", i), get("MXPref", i)}, " ")))
		}
		result = `<DomainDNSSetHostsResult Domain="example.com" IsSuccess="true" />`
	case "namecheap.domains.dns.setsrvrecords":
		z.sent = append(z.sent, "SRV records: "+r.Form.Get("SrvCount"))
		for i := 1; r.Form.Has(fmt.Sprint("Service", i)); i++ {
			z.sent = append(z.sent, strings.Join([]string{
				get("Service", i) + get("Protocol", i), "SRV", get("Priority", i), get("Weight", i), get("Port", i), get("Target", i)}, " "))
		}
		result = "<Result></Result>"
	default:
		http.Error(w, "unexpected command "+command, http.StatusBadRequest)
		return
	}
	fmt.Fprint(w, `<ApiResponse Status="OK"><CommandResponse>`+result+`</CommandResponse></ApiResponse>`)
}

// A push replaces all records, so it has to send back the ones that it must not touch.
func TestPushSendsKeptRecords(t *testing.T) {
	srv := func(service, target string) string {
		return "<Records><Service>" + service + "</Service><Protocol>_tcp</Protocol><Priority>10</Priority>" +
			"<Port>5060</Port><Target>" + target + "</Target><Weight>20</Weight></Records>"
	}
	hosts := []string{
		`<host Name="old" Type="A" Address="192.0.2.1" MXPref="10" TTL="1800" />`,
		`<host Name="@" Type="MX" Address="mail.example.net." MXPref="5" TTL="1800" />`,
		`<host Name="@" Type="TXT" Address="v=spf1 -all" MXPref="10" TTL="1800" />`,
		`<host Name="@" Type="CAA" Address="0 issue &quot;letsencrypt.org&quot;" MXPref="10" TTL="1800" />`,
		`<host Name="www" Type="CNAME" Address="example.net." MXPref="10" TTL="1800" />`,
		`<host Name="blog" Type="URL" Address="http://www.example.net/?a=1" MXPref="10" TTL="1800" />`,
		`<host Name="shop" Type="URL301" Address="https://example.net/" MXPref="10" TTL="1800" />`,
		`<host Name="docs" Type="FRAME" Address="http://example.net/" MXPref="10" TTL="1800" />`,
		`<host Name="old" Type="A" Address="192.0.2.2" MXPref="10" TTL="1800" />`,
		`<host Name="web" Type="A" Address="192.0.2.1" MXPref="10" TTL="1800" />`,
	}
	kept := []string{
		"new A 300 192.0.2.9",
		"old A 1800 192.0.2.1",
		"@ MX 1800 mail.example.net. 5",
		"@ TXT 1800 v=spf1 -all",
		`@ CAA 1800 0 issue "letsencrypt.org"`,
		"www CNAME 1800 example.net.",
		"blog URL 1800 http://www.example.net/?a=1",
		"shop URL301 1800 https://example.net/",
		"docs FRAME 1800 http://example.net/",
		"old A 1800 192.0.2.2",
		"web A 1800 192.0.2.1",
		"SRV records: 1",
		"_sip._tcp SRV 10 20 5060 sip.example.net.",
	}
	parking := `<host Name="www" Type="CNAME" Address="parkingpage.namecheap.com." MXPref="10" TTL="1800" />`
	noPurge := func(dc *models.DomainConfig) { dc.KeepUnknown = true }
	tests := []struct {
		name  string
		zone  fakeZone
		setup func(dc *models.DomainConfig)
		want  []string
	}{
		{"NO_PURGE", fakeZone{hosts: hosts, srv: []string{srv("_sip.", "sip.example.net.")}}, noPurge, kept},
		{"IGNORE", fakeZone{hosts: hosts, srv: []string{srv("_sip.", "sip.example.net.")}}, func(dc *models.DomainConfig) {
			dc.Unmanaged = []*models.UnmanagedConfig{{LabelPattern: "old"}, {RTypePattern: "URL,SRV"}}
		}, []string{kept[0], kept[1], kept[6], kept[9], kept[11], kept[12]}},
		{"neither", fakeZone{hosts: hosts, srv: []string{srv("_sip.", "sip.example.net.")}}, func(*models.DomainConfig) {}, []string{kept[0], "SRV records: 0"}},
		{"refused by the API", fakeZone{hosts: hosts, srv: []string{srv("_sip.", "sip.example.net.")}, refuse: true}, noPurge, nil},
		{"no final dots", fakeZone{srv: []string{srv("_sip", "sip.example.net")}, hosts: []string{
			strings.Replace(hosts[1], "net.", "net", 1), strings.Replace(hosts[4], "net.", "net", 1),
			`<host Name="@" Type="ALIAS" Address="example.net" MXPref="10" TTL="1800" />`,
			`<host Name="home" Type="CNAME" Address="@" MXPref="10" TTL="1800" />`,
		}}, noPurge, []string{kept[0], kept[2], kept[5], "@ ALIAS 1800 example.net.", "home CNAME 1800 example.com.", kept[11], kept[12]}},
		{"declared and kept", fakeZone{hosts: []string{hosts[0], strings.NewReplacer("old", "new", "2.1", "2.9").Replace(hosts[0])}}, func(dc *models.DomainConfig) {
			dc.Unmanaged = []*models.UnmanagedConfig{{LabelPattern: "new"}}
			dc.UnmanagedUnsafe = true
		}, []string{kept[0], "SRV records: 0"}},
		{"SRV beside the parking records", fakeZone{srv: []string{srv("_sip.", "sip.example.net.")}, hosts: []string{
			parking, `<host Name="@" Type="URL" Address="http://www.example.com/?from=@" MXPref="10" TTL="1800" />`,
		}}, noPurge, []string{kept[0], kept[11], kept[12]}},
		{"redirect beside the parking CNAME", fakeZone{hosts: []string{parking, hosts[5]}}, noPurge,
			[]string{kept[0], "www CNAME 1800 parkingpage.namecheap.com.", kept[6], "SRV records: 0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(&tt.zone)
			defer server.Close()
			provider := &namecheapProvider{client: nc.NewClient("api-user", "api-key", "api-user")}
			provider.client.BaseURL = server.URL

			dc := models.MustNewDomainConfig("example.com")
			rc, err := dc.NewRecordConfig("new", 300, "A", "192.0.2.9")
			if err != nil {
				t.Fatal(err)
			}
			dc.Records = models.Records{rc}
			tt.setup(dc)

			existing, err := provider.GetZoneRecords(dc)
			if err != nil {
				t.Fatal(err)
			}
			corrections, _, err := provider.GetZoneRecordsCorrections(dc, existing)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range corrections {
				if c.F == nil {
					continue
				}
				if count := fmt.Sprintf("(%d records)", len(tt.want)-1); !tt.zone.refuse && !strings.Contains(c.Msg, count) {
					t.Errorf("message %q does not contain %q", c.Msg, count)
				}
				if err := c.F(); (err != nil) != tt.zone.refuse {
					t.Fatalf("push error = %v, zone refused = %v", err, tt.zone.refuse)
				}
			}
			if !reflect.DeepEqual(tt.zone.sent, tt.want) {
				t.Errorf("records after the push:\n%s\nwant:\n%s", strings.Join(tt.zone.sent, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}
