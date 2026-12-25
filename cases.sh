#!/usr/bin/env bash
# The real binary against a local fake of Joker's DMAPI, reached as a proxy. One server and folder per case, all at once.
set -u
w=$(mktemp -d); root=$PWD
go build -o "$w/dnscontrol" . >&2 || { printf 'build\tfailed\n'; exit 0; }
cd "$w"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=dmapi.joker.com -addext subjectAltName=DNS:dmapi.joker.com >/dev/null 2>&1
cat > srv.py <<'P'
import json, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
Z = {z: open(z).read() for z in sys.argv[2:]}
PUTS = []
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def out(self, s):
        b = s.encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_CONNECT(self):
        self.send_response(200); self.end_headers(); self.wfile.flush()
        self.connection = TLS.wrap_socket(self.connection, server_side=True)
        self.rfile = self.connection.makefile("rb", -1); self.wfile = self.connection.makefile("wb", 0)
        self.close_connection = False
    def do_GET(self): self.out(json.dumps({"puts": PUTS, "zones": Z}))
    def do_POST(self):
        q = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(), keep_blank_values=True)
        d = q.get("domain", [""])[0]; m = self.path.rsplit("/", 1)[1]
        if m == "login": return self.out("Auth-Sid: s\nStatus-Code: 0\n\ncom\n")
        if m == "dns-zone-list": return self.out("Status-Code: 0\n\n" + "".join(z + " 2030-01-01\n" for z in Z))
        if m == "dns-zone-put":
            Z[d] = q["zone"][0]; PUTS.append(d); return self.out("Status-Code: 0\n\n")
        self.out("Status-Code: 0\n\n" + Z[d] + "\n")
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain("../c.pem", "../k.pem")
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
P
# case_ name, zone, records, command...
case_() {
  local name=$1 zone=$2 recs=$3 p=$port; shift 3
  mkdir "$w/$p"; cd "$w/$p"; printf '%b' "$zone" > example.com; printf '%b' "$zone" > example.net
  python3 ../srv.py $p example.com example.net >srv.log 2>&1 & srv=$!
  for _ in $(seq 100); do curl -s 127.0.0.1:$p/ >/dev/null && break; sleep 0.1; done
  echo '{"none":{"TYPE":"NONE"},"joker":{"TYPE":"JOKER","username":"u","password":"p"}}' > creds.json
  { echo 'var R=NewRegistrar("none");var P=NewDnsProvider("joker");'
    echo "D('example.com',R,DnsProvider(P),DefaultTTL(300)$recs);"
    [ "${two:-}" ] && echo "D('example.net',R,DnsProvider(P),DefaultTTL(300)$recs);"; } > dnsconfig.js
  local out code; out=$(HTTPS_PROXY=http://127.0.0.1:$p SSL_CERT_FILE=$w/c.pem timeout 60 ../dnscontrol "$@" 2>&1); code=$?
  [ "${again:-}" ] && again=$(HTTPS_PROXY=http://127.0.0.1:$p SSL_CERT_FILE=$w/c.pem timeout 60 ../dnscontrol preview 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -cE 'CREATE|MODIFY|DELETE')
  printf '%s\texit=%s; screen: %s%s%s\n' "$name" "$code" \
    "$(sed 's/\x1b\[[0-9;]*m//g' <<<"$out" | grep -E 'CREATE|MODIFY|DELETE|[Ee]rror|FAIL|panic|fatal|WARN|secret|IN |^	|^@|^www' | tr -s ' \t' ' ' | tr '\n' '/' | cut -c1-900)" \
    "$(curl -s 127.0.0.1:$p/ | python3 -c 'import json,sys;d=json.load(sys.stdin);print("; puts:",len(d["puts"]),"zone:",d["zones"]["example.com"].strip().split("\n"), "net same" if d["zones"]["example.com"]==d["zones"]["example.net"] else "")')" \
    "${again:+; changes in the next preview: $again}"
  kill $srv
}
n=0
bg() { n=$((n + 1)); port=$((18200 + n)); (case_ "$@") >"$w/out$(printf %02d $n)" & }
www='www A 0 192.0.2.1 300\n'; a=',A("www","192.0.2.1")'; new=',A("new","192.0.2.9")'
fw='blog URL 0 http://example.net/ 60\nshop FRAME 0 http://example.net/ 60 0 0 "" "" "My shop" ""\n'
mail='info MAILFW 0 me@example.net 60 0 0 1\n'
dyn='$dyndns=yes:user:secret\nhome DYNA 0 192.0.2.7 300\nhome DYNAAAA 0 2001:db8::7 300\n'
all="$fw$mail$dyn"'_443._tcp TLSA 0 "3 1 1 aabb" 300\n'
basic="$www"'@ MX 10 mail.example.org. 300\n@ TXT 0 "v=spf1 -all" 300\n@ CAA 0 issue "letsencrypt.org" 300\n_sip._tcp SRV 10/20 sip.example.org:5060 300\nsub NS 0 ns1.example.org. 300\n'
brec="$a"',MX("@",10,"mail.example.org."),TXT("@","v=spf1 -all"),CAA("@","issue","letsencrypt.org"),SRV("_sip._tcp",10,20,5060,"sip.example.org."),NS("sub","ns1.example.org.")'
bg "plain zone, nothing to change, push" "$basic" "$brec" push
bg "plain zone, one new record, push" "$basic" "$brec$new" push
bg "plain zone, one record removed, push" "$basic$www"'old A 0 192.0.2.5 300\n' "$brec" push
bg "plain zone, the only record removed, push" "$www" '' push
bg "forwards and dynamic records, nothing to change, push" "$www$all" "$a" push
again=1 bg "forwards and dynamic records, one new record, preview" "$www$all" "$a$new" preview
again=1 bg "forwards and dynamic records, one new record, push" "$www$all" "$a$new" push
again=1 bg "forwards and dynamic records, the only managed record removed, push" "$www$all" '' push
bg "forwards and dynamic records, get-zones" "$www$all" "$a" get-zones --format=tsv joker - example.com
again=1 bg "comment lines, one new record, push" "# note\n$www" "$a$new" push
again=1 bg "a line that dnscontrol cannot read, one new record, push" "$www"'bad A 0 none 300\nshort A\n' "$a$new" push
again=1 bg "a line that dnscontrol cannot read, the same name declared, push" "$www"'bad A 0 none 300\n' "$a"',A("bad","192.0.2.3")' push
again=1 bg "URL at the apex and www, A declared for both, push" '@ URL 0 http://example.net/ 60\nwww URL 0 http://example.net/ 60\n' "$a"',A("@","192.0.2.1")' push
again=1 bg "URL at the apex, A declared, preview" '@ URL 0 http://example.net/ 60\n' ',A("@","192.0.2.1")' preview
again=1 bg "URL at www, CNAME declared, push" 'www URL 0 http://example.net/ 60\n' ',CNAME("www","example.org.")' push
again=1 bg "URL at the apex, TXT and MX declared, push" '@ URL 0 http://example.net/ 60\n' ',TXT("@","x"),MX("@",10,"mail.example.org.")' push
again=1 bg "URL and A at the same name, another record added, push" '@ URL 0 http://example.net/ 60\n@ A 0 192.0.2.1 300\n' ',A("@","192.0.2.1")'"$new" push
again=1 bg "dynamic address, A declared, push" "$dyn" ',A("home","192.0.2.9")' push
again=1 bg "dynamic IPv4 address, AAAA declared, push" 'home DYNA 0 192.0.2.7 300\n' ',AAAA("home","2001:db8::9")' push
again=1 bg "mail forward, CNAME at the same label, push" "$mail" ',CNAME("info","example.org.")' push
again=1 bg "NO_PURGE, forwards, one new record, push" "$www$all" ',NO_PURGE'"$new" push
again=1 bg "IGNORE of a forward name, one new record, push" "$www$all" "$a$new"',IGNORE("blog")' push
again=1 bg "TLSA, CNAME declared at the same name, push" 'x TLSA 0 "3 1 1 aabb" 300\n' ',CNAME("x","example.org.")' push
again=1 bg "URL, delegation declared at the same name, push" "$www$fw" "$a"',NS("blog","ns1.example.org.")' push
again=1 bg "URL and A at the same name, AAAA added, push" '@ URL 0 http://example.net/ 60\n@ A 0 192.0.2.1 300\n' ',A("@","192.0.2.1"),AAAA("@","2001:db8::1")' push
again=1 bg "CAA with a tag that dnscontrol does not know beside another, one new record, push" "$www"'@ CAA 0 issueuri "x" 300\n@ CAA 0 issue "letsencrypt.org" 300\n' "$a$new"',CAA("@","issue","letsencrypt.org")' push
bg "a line that dnscontrol cannot read, get-zones to a file" "$www"'bad A 0 none 300\n' "$a" get-zones --format=js --out=out.js joker - example.com
again=1 bg "URL at the apex, NAMESERVER(), one new record, push" '@ URL 0 http://example.net/ 60\n' ',NAMESERVER("ns1.example.org.")'"$new" push
again=1 bg "mail forwards, the first MX declared, push" "$mail"'* MAILFW 0 all@example.net 60 0 0 1\n' ',MX("@",10,"mail.example.org.")' push
again=1 bg "mail forwards, the first MX declared, preview" "$mail" ',MX("@",10,"mail.example.org.")' preview
again=1 bg "mail forward beside an MX, another record added, push" "$mail"'@ MX 10 mail.example.org. 300\n' ',MX("@",10,"mail.example.org.")'"$new" push
again=1 bg "mail forward beside an MX, the MX changed, push" "$mail"'@ MX 10 mail.example.org. 300\n' ',MX("@",10,"mx2.example.org.")' push
again=1 bg "mail forward, MX of a subdomain declared, push" "$mail" ',MX("sub",10,"mail.example.org.")' push
again=1 bg "odd kept lines, one new record, push" "$www"'x  URL\t0 "http://example.net/a b?q=%20&r=\\\\\\"+1;#f"  60 0 0\ny FRAME 0 http://example.net/ 60 0 0 "X-A: \\\\n" "" "" ""\nm\303\274 URL 0 http://example.net/ 60\nz TLSA 0 "" 300\n' "$a$new" push
bg "a line that dnscontrol cannot read, get-zones on the screen" "$www"'bad A 0 none 300\n' "$a" get-zones --format=js joker - example.com
again=1 bg "TXT with an empty value, one new record, push" "$www"'e TXT 0 "" 300\n' "$a$new" push
again=1 bg "URL with a Unicode name, A declared for it, push" 'm\303\274 URL 0 http://example.net/ 60\n' ',A("m\303\274","192.0.2.9")' push
two=1 bg "two zones, --cmode=all, push" "$www$all" "$a$new" push --cmode=all
bg "forwards, zone exists, create-domains" "$www$all" "$a" create-domains
wait
cat "$w"/out*
# Mutants of the changed file: the new test must fail on each one.
cp -r "$root" "$w/m"; cd "$w/m"; f=providers/joker/records.go; cp $f $w/orig.go
mut() {
  cp $w/orig.go $f; sed -i "$2" $f
  if cmp -s $f $w/orig.go; then r="no such line"
  elif ! go vet ./providers/joker >/dev/null 2>&1 && ! go test -count=1 -run XXX ./providers/joker >/dev/null 2>&1; then r="does not build"
  elif go test -count=1 ./providers/joker >/dev/null 2>&1; then r=survives; else r=killed; fi
  printf 'mutant: %s\t%s\n' "$1" "$r"
}
mut "MAILFW is a name like the others" 's/recordType == "MAILFW"/recordType == "-"/'
mut "MAILFW replaced by a CNAME" 's/{{"MX"}}/{{"MX", "CNAME"}}/'
mut "MAILFW: MX of the label" 's/label, groups = "@", /groups = /'
mut "no length guard" 's/len(parts) < 2 || strings.HasPrefix(line, "\$")/strings.HasPrefix(line, "$")/'
mut "kept lines not told apart by domain" 's/api.kept.Store(domain, /api.kept.Store("x", /; s/api.kept.Load(dc.Name)/api.kept.Load("x")/'
mut "the dollar line is not told apart" 's/if strings.HasPrefix(line, "\$") {/if false {/'
mut "plan without the line" 's/(replaced by %s)", line, rc.Type/(replaced by %s)", "", rc.Type/'
mut "ordinary changes not shown" 's/msgs := result.Msgs/msgs := []string{}/'
mut "no lines of the same type" 's/same := \[\]string{recordType}/same := []string{"-"}/'
mut "no URL" 's/case "URL", "FRAME"/case "-", "FRAME"/'
mut "no FRAME" 's/case "URL", "FRAME"/case "URL", "-"/'
mut "no ALIAS" 's/"FRAME", "ALIAS"/"FRAME", "-"/'
mut "no A for a forward" 's/append(same, "A", "AAAA")/append(same, "AAAA")/'
mut "no AAAA for a forward" 's/append(same, "A", "AAAA")/append(same, "A")/'
mut "no DYNA" 's/case "DYNA", "DYNAAAA"/case "-", "DYNAAAA"/'
mut "no DYNAAAA" 's/case "DYNA", "DYNAAAA"/case "DYNA", "-"/'
mut "no CNAME" 's/{same, {"CNAME"}}/{same}/'
mut "no NS" 's/\[\]string{"NS"}/[]string{"-"}/'
mut "NS at the apex too" 's/label != "@"/label != "-"/'
mut "existing records are not looked at" 's/ \&\& find(existing, types) == nil//'
mut "label compared as it is" 's/strings.EqualFold(rc.Name, label)/rc.Name == label/'
mut "label not compared" 's/strings.EqualFold(rc.Name, label) \&\& //'
mut "comments kept" 's/ || strings.HasPrefix(line, "#")//'
mut "kept lines not sent" 's/strings.Join(kept, "\\n") + "\\n" + //'
