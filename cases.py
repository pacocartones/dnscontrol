# The real binary against a local fake of the Namecheap API (BaseURL in creds.json). One server per case, all at once.
import concurrent.futures as cf, http.server, json, os, re, shutil, subprocess, tempfile, threading
from urllib.parse import parse_qs
from xml.sax.saxutils import quoteattr, escape

ROOT = os.getcwd()
W = tempfile.mkdtemp()
subprocess.run(["go", "build", "-o", W + "/dnscontrol", "."], check=True)


class Zone:
    """Stores what is set and gives it back unchanged."""

    def __init__(self, hosts, srv, fail=""):
        self.z = {d: [list(hosts), list(srv)] for d in ("example.com", "example.net")}
        self.fail, self.puts = fail, []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_POST(self):
                q = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode(), keep_blank_values=True).items()}
                b = outer.answer(q).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d/" % self.s.server_port
        threading.Thread(target=self.s.serve_forever, daemon=True).start()

    def answer(self, q):
        c = q["Command"].rsplit(".", 1)[1].lower()
        if c == self.fail:
            return '<ApiResponse Status="ERROR"><Errors><Error Number="1">refused by the test</Error></Errors></ApiResponse>'
        if c == "getlist":
            return '<ApiResponse Status="OK"><CommandResponse><DomainGetListResult>' + "".join('<Domain ID="1" Name="%s" />' % x for x in self.z) + \
                "</DomainGetListResult><Paging><TotalItems>2</TotalItems><CurrentPage>1</CurrentPage><PageSize>100</PageSize></Paging></CommandResponse></ApiResponse>"
        z = self.z[q["SLD"] + "." + q["TLD"]]
        if c == "gethosts":
            r = '<DomainDNSGetHostsResult Domain="x" IsUsingOurDNS="true">' + "".join(
                '<host HostId="%d" Name=%s Type=%s Address=%s MXPref="%s" TTL="%s" />' % (i, quoteattr(n), quoteattr(t), quoteattr(a), p, ttl)
                for i, (n, t, a, p, ttl) in enumerate(z[0])) + "</DomainDNSGetHostsResult>"
        elif c == "getsrvrecords":
            r = "<Result>" + "".join("<Records>" + "".join("<%s>%s</%s>" % (k, escape(str(v)), k) for k, v in zip(
                ("Service", "Protocol", "Priority", "Weight", "Port", "Target"), s)) + "</Records>" for s in z[1]) + "</Result>" if z[1] else ""
        elif c == "sethosts" and self.fail == "refuse":
            r = '<DomainDNSSetHostsResult Domain="x" IsSuccess="false" />'
        elif c == "sethosts":
            self.puts.append("hosts")
            z[0] = []
            i = 1
            while "HostName%d" % i in q:
                z[0].append(tuple(q.get(k + str(i), d) for k, d in (("HostName", ""), ("RecordType", ""), ("Address", ""), ("MXPref", "10"), ("TTL", "1800"))))
                i += 1
            r = '<DomainDNSSetHostsResult Domain="x" IsSuccess="true" />'
        elif c == "setsrvrecords":
            self.puts.append("srv")
            z[1] = [tuple(q[k + str(i)] for k in ("Service", "Protocol", "Priority", "Weight", "Port", "Target")) for i in range(1, int(q["SrvCount"]) + 1)]
            r = "<Result><Inserted>0</Inserted></Result>"
        else:
            r = ""
        return '<ApiResponse Status="OK"><CommandResponse>' + r + "</CommandResponse></ApiResponse>"

    def show(self, d="example.com"):
        return [" ".join((n, t, a if len(a) < 90 else "%s...(%d)" % (a[:12], len(a)), p if t == "MX" else "", ttl)).replace("  ", " ") for n, t, a, p, ttl in self.z[d][0]] + \
               [" ".join((s + "|" + p, "SRV", *map(str, x))) for s, p, *x in self.z[d][1]]


def screen(text):
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    keep = re.compile(r"CREATE|MODIFY|DELETE|error|FAIL|panic|GENERATE|SUCCESS|FAILURE|not being deleted|IGNORE|Skipping|^\s+\w+\(|^[\w@*].*\t|refused", re.I)
    return " / ".join(" ".join(x.split()) for x in text.splitlines() if keep.search(x) and "Waiting" not in x)[:900]


def case(args):
    n, (name, hosts, srv, js, opt) = args
    z = Zone(hosts, srv, opt.get("fail", ""))
    d = "%s/c%d" % (W, n)
    os.mkdir(d)
    json.dump({"none": {"TYPE": "NONE"}, "nc": {"TYPE": "NAMECHEAP", "apiuser": "u", "apikey": "k", "BaseURL": z.url}}, open(d + "/creds.json", "w"))
    doms = ["example.com"] + (["example.net"] if opt.get("two") else [])
    open(d + "/dnsconfig.js", "w", encoding="utf-8").write('var R=NewRegistrar("none");var P=NewDnsProvider("nc");\n' + "".join(
        "D('%s',R,DnsProvider(P),DefaultTTL(300)%s);\n" % (x, "," + js if js else "") for x in doms))
    run = lambda *a: subprocess.run([W + "/dnscontrol", *a], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)  # noqa: E731
    p = run(*opt.get("cmd", ["push"]))
    out = "exit=%d; screen: %s; requests: %s; zone: %s" % (p.returncode, screen(p.stdout.decode("utf-8", "replace")), z.puts, z.show())
    if opt.get("two"):
        out += "; second zone same: %s" % (z.show("example.net") == z.show())
    if "cmd" not in opt and not opt.get("fail"):
        t = re.sub(r"\x1b\[[0-9;]*m", "", run("preview").stdout.decode("utf-8", "replace"))
        out += "; next preview: %d changes%s" % (len(re.findall(r"[+±-] (?:CREATE|MODIFY|DELETE)", t)), ", ERROR" if re.search("error|panic", t, re.I) else "")
    z.s.shutdown()
    return name, out.replace(z.url, "URL").replace("\n", " ").replace("\t", " ")


h = lambda n, t, a, p="10", ttl="1800": (n, t, a, p, ttl)  # noqa: E731
www = [h("www", "A", "192.0.2.1", ttl="300")]
A, NEW, NP = 'A("www","192.0.2.1")', ',A("new","192.0.2.9")', ",NO_PURGE"
SRV = [("_sip.", "_tcp", 10, 20, 5060, "sip.example.net.")]
NODOT = [("_sip", "_tcp", 10, 20, 5060, "sip.example.net.")]
other = [h("@", "MX", "mail.example.net.", "5"), h("@", "TXT", "v=spf1 -all"), h("@", "CAA", '0 issue "letsencrypt.org"'), h("old", "A", "192.0.2.5"),
         h("six", "AAAA", "2001:db8::5"), h("cn", "CNAME", "example.net."), h("al", "ALIAS", "example.net."), h("sub", "NS", "ns1.example.net."),
         h("blog", "URL", "http://example.net/?a=1&b=2"), h("shop", "URL301", "https://example.net/"), h("docs", "FRAME", "http://example.net/")]
decl = A + ',MX("@",5,"mail.example.net.",TTL(1800)),TXT("@","v=spf1 -all",TTL(1800)),CAA("@","issue","letsencrypt.org",TTL(1800)),SRV("_sip._tcp",10,20,5060,"sip.example.net.")'
basic = www + other[:3]
park = [h("www", "CNAME", "parkingpage.namecheap.com."), h("@", "URL", "http://www.example.com/?from=@")]
C = [
    ("plain zone, nothing to change", basic, SRV, decl, {}),
    ("plain zone, one new record", basic, SRV, decl + NEW, {}),
    ("plain zone, one record removed", basic + [h("old", "A", "192.0.2.5")], SRV, decl, {}),
    ("plain zone, the only record removed", www, [], "", {}),
    ("plain zone, one new record, preview", basic, SRV, decl + NEW, {"cmd": ["preview"]}),
    ("NO_PURGE, nothing to change", www + other, SRV, A + NP, {}),
    ("NO_PURGE, one new record, preview", www + other, SRV, A + NP + NEW, {"cmd": ["preview"]}),
    ("NO_PURGE, one new record", www + other, SRV, A + NP + NEW, {}),
    ("NO_PURGE, one new record, two zones, --cmode=all", www + other, SRV, A + NP + NEW, {"cmd": ["push", "--cmode=all"], "two": 1}),
    ("NO_PURGE and ENSURE_ABSENT of one record", www + other, [], A + NP + ',A("old","192.0.2.5",ENSURE_ABSENT_REC())', {}),
    ("NO_PURGE, 60 records kept", www + [h("n%d" % i, "A", "192.0.2.%d" % i) for i in range(60)], [], A + NP + NEW, {}),
    ("IGNORE by name, one new record", www + other[3:4], [], A + NEW + ',IGNORE("old")', {}),
    ("IGNORE by type, one new record", www + other, SRV, A + NEW + ',IGNORE("*","URL,URL301,FRAME,SRV,MX,TXT,CAA,A,AAAA,CNAME,ALIAS,NS"),DISABLE_IGNORE_SAFETY_CHECK', {}),
    ("IGNORE by target, one new record", www + other[5:6], [], A + NEW + ',IGNORE("","","example.net.")', {}),
    ("IGNORE of one name, the others removed", www + other, SRV, A + ',IGNORE("old")', {}),
    ("IGNORE of a declared record, safety check off, one new record", www, [], A + NEW + ',IGNORE("www"),DISABLE_IGNORE_SAFETY_CHECK', {}),
    ("IGNORE of a declared record with another value, safety check off", www, [], 'A("www","192.0.2.77"),IGNORE("www"),DISABLE_IGNORE_SAFETY_CHECK', {}),
    ("IGNORE_EXTERNAL_DNS, one new record", www + [h("app", "A", "192.0.2.6"), h("a-app", "TXT", "heritage=external-dns,external-dns/owner=me")], [], A + NEW + ",IGNORE_EXTERNAL_DNS()", {}),
    ("URL, URL301 and FRAME declared, new", www, [], A + ',URL("blog","http://example.net/?a=1&b=2"),URL301("shop","https://example.net/"),FRAME("docs","http://example.net/")', {}),
    ("URL, URL301 and FRAME declared, nothing to change", www + other[8:], [], A + ',URL("blog","http://example.net/?a=1&b=2",TTL(1800)),URL301("shop","https://example.net/",TTL(1800)),FRAME("docs","http://example.net/",TTL(1800))', {}),
    ("URL declared, another record new", www + other[8:9], [], A + ',URL("blog","http://example.net/?a=1&b=2",TTL(1800))' + NEW, {}),
    ("URL with a quote, a space and a non-ASCII letter, NO_PURGE", www + [h("q", "URL", 'http://example.net/?q="a b";\\é%20')], [], A + NP + NEW, {}),
    ("SRV without the dot, NO_PURGE, one new record", www, NODOT, A + NP + NEW, {}),
    ("SRV without the dot, declared, nothing else", www, NODOT, A + ',SRV("_sip._tcp",10,20,5060,"sip.example.net.")', {}),
    ("SRV without the dot, not declared", www, NODOT, A, {}),
    ("SRV without the dot, IGNORE by name, one new record", www, NODOT, A + NEW + ',IGNORE("_sip._tcp","SRV")', {}),
    ("SRV under a subdomain, NO_PURGE, one new record", www, [("_sip", "_tcp.sub", 10, 20, 5060, "sip.example.net.")], A + NP + NEW, {}),
    ("parking records, one new record", park, [], 'A("new","192.0.2.9")', {}),
    ("parking records, NO_PURGE, one new record", park, [], 'A("new","192.0.2.9")' + NP, {}),
    ("parking records and SRV, NO_PURGE, one new record", park, SRV, 'A("new","192.0.2.9")' + NP, {}),
    ("parking records and SRV, one new record", park, SRV, 'A("new","192.0.2.9")', {}),
    ("the parking CNAME and a redirect of the user, NO_PURGE, one new record", [park[0], h("@", "URL", "https://example.net/")], [], 'A("new","192.0.2.9")' + NP, {}),
    ("the parking CNAME and a redirect of the user, one new record", [park[0], h("@", "URL", "https://example.net/")], [], 'A("new","192.0.2.9")', {}),
    ("NO_PURGE and IGNORE_EXTERNAL_DNS, one new record", www + [h("app", "A", "192.0.2.6"), h("a-app", "TXT", "heritage=external-dns,external-dns/owner=me")], [], A + NEW + NP + ",IGNORE_EXTERNAL_DNS()", {}),
    ("CNAME on the website, A declared at its name, NO_PURGE", other[5:6], [], 'A("cn","192.0.2.1")' + NP, {}),
    ("URL on the website, A declared at its name, NO_PURGE", other[8:9], [], 'A("blog","192.0.2.1")' + NP, {}),
    ("URL on the website, A declared at its name, no NO_PURGE", other[8:9], [], 'A("blog","192.0.2.1")', {}),
    ("TXT that dnscontrol would not accept, NO_PURGE", www + [h("t1", "TXT", 'say "hi"'), h("t2", "TXT", " a "), h("t3", "TXT", ""), h("t4", "TXT", "k=v; a\\b"), h("t5", "TXT", "x" * 400), h("t6", "TXT", '"quoted"')], [], A + NP + NEW, {}),
    ("null MX, NO_PURGE", www + [h("nomail", "MX", ".", "0")], [], A + NP + NEW, {}),
    ("wildcard, capitals and an IDN name, NO_PURGE", www + [h("*", "A", "192.0.2.3"), h("Big", "CNAME", "Example.NET."), h("xn--mller-kva", "A", "192.0.2.4")], [], A + NP + NEW, {}),
    ("CNAME, MX, ALIAS, NS and SRV without the last dot, NO_PURGE", www + [h("nd", "CNAME", "example.net"), h("nd2", "MX", "mail.example.net", "5"), h("nd3", "ALIAS", "example.net"), h("nd4", "NS", "ns1.example.net")], [("_sip", "_tcp", 10, 20, 5060, "sip.example.net")], A + NP + NEW, {}),
    ("NS at the apex in the answer, NO_PURGE", www + [h("@", "NS", "ns1.example.net.")], [], A + NP + NEW, {}),
    ("NAMESERVER() declared, NO_PURGE", www + other[:1], [], A + NP + NEW + ',NAMESERVER("ns1.example.net.")', {}),
    ("a type that dnscontrol cannot read (MXE), NO_PURGE", www + [h("@", "MXE", "192.0.2.8")], [], A + NP + NEW, {}),
    ("the API refuses the hosts, NO_PURGE", www + other, SRV, A + NP + NEW, {"fail": "sethosts"}),
    ("the API refuses the SRV records, NO_PURGE", www + other, SRV, A + NP + NEW, {"fail": "setsrvrecords"}),
    ("the API answers IsSuccess=false, NO_PURGE", www + other, SRV, A + NP + NEW, {"fail": "refuse"}),
    ("the API fails to give the SRV records, NO_PURGE", www + other, SRV, A + NP + NEW, {"fail": "getsrvrecords"}),
    ("CNAME, MX, ALIAS and NS whose target is @, NO_PURGE", www + [h("a1", "CNAME", "@"), h("a2", "MX", "@", "5"), h("a3", "ALIAS", "@"), h("a4", "NS", "@")], [("_sip.", "_tcp", 10, 20, 5060, "@")], A + NP + NEW, {}),
    ("the same, a bare name", www + [h("a1", "CNAME", "foo"), h("a2", "MX", "foo", "5"), h("a3", "ALIAS", "foo"), h("a4", "NS", "foo")], [("_sip.", "_tcp", 10, 20, 5060, "foo")], A + NP + NEW, {}),
    ("CNAME @ on the website, declared as the domain", [h("a1", "CNAME", "@")], [], 'CNAME("a1","example.com.",TTL(1800))', {}),
    ("SRV with the target ., NO_PURGE", www, [("_sip.", "_tcp", 0, 0, 0, ".")], A + NP + NEW, {}),
    ("ALIAS at the apex on the website, A declared there, NO_PURGE", [h("@", "ALIAS", "example.net.")], [], 'A("@","192.0.2.1")' + NP, {}),
    ("two MX of the same target, NO_PURGE", www + [h("@", "MX", "mail.example.net.", "5"), h("@", "MX", "mail.example.net.", "10")], [], A + NP + NEW, {}),
    ("A on the website, CNAME declared at its name, NO_PURGE", www, [], 'CNAME("www","example.net.")' + NP, {}),
    ("parking CNAME and a redirect of the user to http://www. of the same domain, NO_PURGE", [park[0], h("@", "URL", "http://www.example.com/")], [], 'A("new","192.0.2.9")' + NP, {}),
    ("get-zones", www + other, NODOT, A, {"cmd": ["get-zones", "--format=tsv", "nc", "-", "example.com"]}),
]


def integration(_):
    """The repository's own integration tests, with NAMECHEAP allowed in the two IGNORE groups, against the fake."""
    z = Zone([], [])
    d = W + "/it"
    shutil.copytree(ROOT, d, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    f = d + "/integrationTest/integration_test.go"
    s = open(f, encoding="utf-8").read()
    open(f, "w", encoding="utf-8").write(re.sub(r'\n\s*"NAMECHEAP", // Will fail until converted[^\n]*', "", s))
    env = dict(os.environ, NAMECHEAP_BASEURL=z.url, NAMECHEAP_KEY="k", NAMECHEAP_USER="u", NAMECHEAP_DOMAIN="example.com")
    p = subprocess.run(["go", "test", "-count=1", "-v", "-run", "TestDNSProviders", ".", "-args", "-provider", "NAMECHEAP"], cwd=d + "/integrationTest",
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=400)
    t = p.stdout.decode("utf-8", "replace")
    fails = [re.sub(r"\s*\(.*", "", x) for x in re.findall(r"^\s*--- FAIL: \S+/(\d+:\S+.*)", t, re.M)]
    print(t[-3000:].replace("\t", " ") if p.returncode else "", flush=True)
    return "integration tests of the repository", "exit=%d; %d pass, %d fail: %s" % (p.returncode, len(re.findall(r"^\s*--- PASS: \S+/", t, re.M)), len(fails), fails)


MUT = [
    ("dc.Records sent as before", "generateRecords(dc.Name, records)", "generateRecords(dc.Name, dc.Records)"),
    ("service joined as it is", 'strings.TrimSuffix(srvRecord.Service, ".") + "." + srvRecord.Protocol', "srvRecord.Service + srvRecord.Protocol"),
    ("dot added always", 'strings.TrimSuffix(srvRecord.Service, ".")', "srvRecord.Service"),
    ("URL quoted", "rc.AsURL().Location", "rc.GetRDATA().String()"),
    ("URL301 quoted", "rc.AsURL301().Location", "rc.GetRDATA().String()"),
    ("FRAME quoted", "rc.AsFRAME().Target", "rc.GetRDATA().String()"),
    ("parking hides the SRV", "records.Hosts = nil", "return nil, nil"),
    ("IsSuccess not read", "!result.IsSuccess", "false"),
    ("SRV sent after a refusal", "err = errors.New(\"namecheap refused the records: setHosts returned IsSuccess=false\")\n\t\t\treturn err", "err = errors.New(\"x\")\n\t\t\t_, _ = n.client.DomainSRVSetRecords(sld, tld, srvRecs)\n\t\t\treturn err"),
    ("duplicates sent", "withoutDuplicates(result.DesiredPlus)", "result.DesiredPlus"),
    ("message counts the declared", "len(records), desc)", "len(dc.Records), desc)"),
    ("MX without the dot", "dnsHost.MXPref, dnsHost.Address, targetFlags(dnsHost.Address))", "dnsHost.MXPref, dnsHost.Address)"),
    ("CNAME without the dot", "NewRecordConfigParse(label, ttl, dnsHost.Type, dnsHost.Address, targetFlags(dnsHost.Address))", "NewRecordConfigParse(label, ttl, dnsHost.Type, dnsHost.Address)"),
    ("ALIAS parsed", '"ALIAS", "FRAME"', '"FRAME"'),
    ("ALIAS without the dot", "NewRecordConfig(label, ttl, dnsHost.Type, dnsHost.Address, targetFlags(dnsHost.Address))", "NewRecordConfig(label, ttl, dnsHost.Type, dnsHost.Address)"),
    ("SRV target without the dot", "\t\t\ttargetFlags(srvRecord.Target),\n", ""),
    ("every target a full name", 'strings.Contains(target, ".")', "true"),
    ("no target a full name", 'strings.Contains(target, ".")', "false"),
    ("key without the name", 'rc.GetLabel() + " " + rc.Type', "rc.Type"),
    ("key without the type", 'rc.GetLabel() + " " + rc.Type + " "', 'rc.GetLabel() + " "'),
    ("key without the value", 'rc.Type + " " + rc.GetRDATA().String()', "rc.Type"),
    ("any http://www. URL is parking", '"http://www."+domain)', '"http://www.")'),
    ("any URL is parking", 'strings.HasPrefix(records.Hosts[1].Address, "http://www."+domain)', "true"),
    ("parking records kept", "records.Hosts = nil", "_ = records"),
]


def mutants(_):
    out = []
    d = W + "/mut"
    shutil.copytree(ROOT, d, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    f = d + "/providers/namecheap/namecheapProvider.go"
    s = open(f, encoding="utf-8").read()
    for name, a, b in MUT:
        if s.count(a) != 1:
            out.append(("mutant: " + name, "no such line")); continue
        open(f, "w", encoding="utf-8").write(s.replace(a, b))
        p = subprocess.run(["go", "test", "-count=1", "./providers/namecheap"], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        t = p.stdout.decode()
        out.append(("mutant: " + name, "does not build" if "build failed" in t else "survives" if p.returncode == 0 else "killed"))
    return out


with cf.ThreadPoolExecutor(12) as ex:
    m, it = ex.submit(mutants, 0), ex.submit(integration, 0)
    for r in ex.map(case, enumerate(C)):
        print("\t".join(r), flush=True)
    print("\t".join(it.result()))
    for r in m.result():
        print("\t".join(r))
