#!/usr/bin/env bash
# The real binary against a local fake of the Loopia API, reached as a proxy. One server and folder per case, all at once.
set -u
w=$(mktemp -d)
go build -o "$w/dnscontrol" . >&2 || { printf 'build\tfailed\n'; exit 0; }
cd "$w"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=api.loopia.se -addext subjectAltName=DNS:api.loopia.se >/dev/null 2>&1
cat > srv.py <<'P'
import collections, json, ssl, sys, threading, time, xmlrpc.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
L = threading.Lock()
S = {"zones": {}, "fail": [], "limit": 0, "log": [], "id": 100}
CALLS = collections.deque()
def rec(t, d):
    S["id"] += 1
    return {"type": t, "ttl": 300, "priority": 0, "rdata": d, "record_id": S["id"]}
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def out(self, b, code=200):
        self.send_response(code); self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_CONNECT(self):
        self.send_response(200); self.end_headers(); self.wfile.flush()
        self.connection = TLS.wrap_socket(self.connection, server_side=True)
        self.rfile = self.connection.makefile("rb", -1); self.wfile = self.connection.makefile("wb", 0)
        self.close_connection = False
    def do_GET(self):
        with L:
            zone = {z: {n: ["%s %s" % (r["type"], r["rdata"]) for r in rs] for n, rs in v.items()} for z, v in S["zones"].items()}
            o = {"log": S["log"], "zone": zone}
        self.out(json.dumps(o).encode())
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with L:
            if self.path == "/reset":
                b = json.loads(raw); CALLS.clear()
                S.update(fail=b.get("fail", []), limit=b.get("limit", 0), log=[], zones={})
                for z in b["zones"]:
                    S["zones"][z] = {"@": [rec("NS", "ns1.loopia.se."), rec("NS", "ns2.loopia.se."), rec("A", "192.0.2.1")]}
                    for i, n in enumerate(b["names"]):
                        S["zones"][z][n] = [rec("A", "192.0.2.%d" % (i + 2))]
                    if b.get("txt"): S["zones"][z]["www"].append(rec("TXT", "keep"))
                return self.out(b"{}")
            if self.path == "/fail":
                S["fail"] = json.loads(raw); S["log"] = []
                return self.out(b"{}")
            args, m = xmlrpc.client.loads(raw)
            a = args[2:]
            fault = lambda c, s: self.out(xmlrpc.client.dumps(xmlrpc.client.Fault(c, s)).encode())
            if S["limit"]:  # a sliding window of one minute, as in the page of the API
                now = time.time()
                while CALLS and now - CALLS[0] > 60: CALLS.popleft()
                if len(CALLS) >= S["limit"]: return fault(429, "Rate limit exceeded.")
                CALLS.append(now)
            for f in S["fail"]:
                if f["m"] == m and f["n"] != 0 and f.get("sub", a[1] if len(a) > 1 else "") == (a[1] if len(a) > 1 else ""):
                    f["n"] -= 1
                    if f["code"] > 1000: return self.out(b"no", f["code"] - 1000)
                    return fault(f["code"], "Rate limit exceeded." if f["code"] == 429 else "Login credentials not valid.")
            z = S["zones"].get(a[0]) if a else None
            if m == "getDomains": r = [{"domain": x} for x in S["zones"]]
            elif m == "getSubdomains": r = list(z)
            elif m == "getZoneRecords": r = z.get(a[1], [])
            else:
                r = "OK"; n = z.setdefault(a[1], [])
                if m == "addZoneRecord":
                    S["id"] += 1; n.append(dict(a[2], record_id=S["id"])); S["log"].append("add %s %s %s" % (a[1], a[2]["type"], a[2]["rdata"]))
                elif m == "updateZoneRecord":
                    i = [x["record_id"] for x in n].index(a[2]["record_id"]); n[i] = dict(a[2]); S["log"].append("update %s %s" % (a[1], a[2]["rdata"]))
                elif m == "removeZoneRecord":
                    x = [x for x in n if x["record_id"] == a[2]][0]; n.remove(x); S["log"].append("remove %s %s %s" % (a[1], x["type"], x["rdata"]))
                elif m == "removeSubdomain":
                    del z[a[1]]; S["log"].append("removeSubdomain %s" % a[1])
            self.out(xmlrpc.client.dumps((r,), methodresponse=True).encode())
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain("../c.pem", "../k.pem")
H.timeout = 100
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
P
port=18100
new() { # a folder and a server for one case
  port=$((port + 1)); mkdir "$w/$port"; cd "$w/$port"; api=http://127.0.0.1:$port
  python3 ../srv.py $port >srv.log 2>&1 &
  srv=$!
  for _ in $(seq 100); do curl -s $api/ >/dev/null && break; sleep 0.1; done
  printf '{"none":{"TYPE":"NONE"},"loopia":{"TYPE":"LOOPIA","username":"u","password":"p"},"bind":{"TYPE":"BIND","directory":"zones"}}' > creds.json
}
post() { curl -s -X POST -d "$2" "$api/$1" >/dev/null; }
dc() { HTTPS_PROXY=$api SSL_CERT_FILE=$w/c.pem timeout 110 ../dnscontrol "$@" 2>&1; }
conf() { # records of example.com, after the A of the apex
  printf 'var R=NewRegistrar("none");var P=NewDnsProvider("loopia");var B=NewDnsProvider("bind");\nD("example.com",R,DnsProvider(P),DefaultTTL(300),NAMESERVER_TTL(300)%s%s);\n' "$apex" "$1" > dnsconfig.js
}
apex=',A("@","192.0.2.1")'
txt=false
same=',A("www","192.0.2.2"),A("mail","192.0.2.3")'
run() { # what the user sees, what is written, and the zone that is left
  out=$(dc "$@"); code=$?
  printf 'exit=%s; screen: %s%s' "$code" \
    "$(sed 's/\x1b\[[0-9;]*m//g' <<<"$out" | grep -E 'CREATE|MODIFY|DELETE|[Ee]rror|FAIL|panic|deletion of|^Done' | tr -s ' ' | tr '\n' '/' | cut -c1-900)" \
    "$(curl -s $api/ | python3 -c 'import json,sys;d=json.load(sys.stdin);print("; writes:",d["log"],"zone:",d["zone"].get("example.com"))')"
}
start() { # fail list, records
  new; post reset "{\"zones\":[\"example.com\"],\"names\":[\"www\",\"mail\"],\"fail\":$1,\"txt\":$txt}"; conf "$2"
}
case_() { # name, fail list, records, command
  start "$2" "$3"; printf '%s\t%s\n' "$1" "$(run "$4")"; kill $srv
}
twice() { # as case_, and a second push without a limit
  start "$2" "$3"; printf '%s\t%s\n' "$1" "$(run push)"
  post fail '[]'; printf '%s, then a second push without a limit\t%s\n' "$1" "$(run push)"; kill $srv
}
bind_() { # name, fail list: BIND as a second provider, its zone file as dnscontrol wrote it
  start '[]' "$same"',DnsProvider(B)'; dc push >/dev/null; b=$(grep -c 'NS' zones/example.com.zone)
  post fail "$2"; r=$(run push)
  printf '%s\t%s; lines with NS in the BIND file: %s before, %s after\n' "$1" "$r" "$b" "$(grep -c 'NS' zones/example.com.zone)"; kill $srv
}
getzones() {
  start "$www" "$same"; out=$(dc get-zones --format=tsv loopia - example.com); code=$?
  printf 'limit on www, get-zones\texit=%s; %s\n' "$code" "$(grep -vE '^XMLresp|Rate-Lim' <<<"$out" | tr '\t' ' ' | tr '\n' '/' | cut -c1-500)"; kill $srv
}
four() { # four zones of 20 names that are already right, and 60 calls in any minute
  new; post reset "{\"zones\":[\"a.example\",\"b.example\",\"c.example\",\"d.example\"],\"names\":[$(seq -f '"h%g"' -s, 1 19)],\"limit\":60}"
  { echo 'var R=NewRegistrar("none");var P=NewDnsProvider("loopia");'
    for z in a b c d; do
      printf 'D("%s.example",R,DnsProvider(P),DefaultTTL(300),A("@","192.0.2.1")' $z
      for i in $(seq 1 19); do printf ',A("h%s","192.0.2.%s")' "$i" $((i + 1)); done; echo ');'
    done; } > dnsconfig.js
  out=$(dc preview); code=$?
  printf 'four right zones of 20 names, 60 calls a minute, preview\texit=%s; proposes to create records that exist: %s; reports the limit as an error: %s\n' "$code" \
    "$(grep -q CREATE <<<"$out" && echo yes || echo no)" "$(grep -q 'RPC Error: (429)' <<<"$out" && echo yes || echo no)"; kill $srv
}
www='[{"m":"getZoneRecords","sub":"www","n":-1,"code":429}]'
ns() { printf '[{"m":"getZoneRecords","sub":"@","n":1,"code":%s}]' "$1"; }
own=',NAMESERVER("ns1.loopia.se."),NAMESERVER("ns2.loopia.se.")'
n=0
bg() { n=$((n + 1)); port=$((18100 + n * 10)); ("$@") >"$w/out$(printf %02d $n)" & }
bg case_ "no limit, nothing to change, preview" '[]' "$same" preview
bg case_ "no limit, one new record, push" '[]' "$same"',A("new","192.0.2.9")' push
bg case_ "no limit, one changed record, push" '[]' ',A("www","192.0.2.9"),A("mail","192.0.2.3")' push
bg case_ "no limit, one record out of the config, push" '[]' ',A("www","192.0.2.2")' push
bg case_ "no limit, NAMESERVER() for both, push" '[]' "$same$own" push
bg bind_ "no limit, BIND as well, push" '[]'
bg case_ "limit on the list of zones, preview" '[{"m":"getDomains","n":-1,"code":429}]' "$same" preview
bg case_ "limit on the nameservers alone, push" "$(ns 429)" "$same" push
bg case_ "limit on the nameservers alone, NAMESERVER() for both, push" "$(ns 429)" "$same$own" push
bg case_ "fault 401 on the nameservers alone, push" "$(ns 401)" "$same" push
bg case_ "fault 401 on the nameservers alone, NAMESERVER() for both, push" "$(ns 401)" "$same$own" push
bg case_ "fault 401 on the nameservers alone, one new and one changed record, push" "$(ns 401)" ',A("www","192.0.2.9"),A("mail","192.0.2.3"),A("new","192.0.2.8")' push
bg bind_ "limit on the nameservers alone, BIND as well, push" "$(ns 429)"
bg bind_ "fault 401 on the nameservers alone, BIND as well, push" "$(ns 401)"
bg case_ "limit on the list of names, push" '[{"m":"getSubdomains","n":-1,"code":429}]' "$same" push
bg case_ "limit on www, nothing to change, preview" "$www" "$same" preview
bg twice "limit on www, nothing to change, push" "$www" "$same"
bg twice "limit on www, www changed, push" "$www" ',A("www","192.0.2.9"),A("mail","192.0.2.3")'
bg case_ "limit on www, www out of the config, push" "$www" ',A("mail","192.0.2.3")' push
bg bind_ "limit on www, BIND as well, push" "$www"
bg case_ "HTTP 429 on www, preview" '[{"m":"getZoneRecords","sub":"www","n":-1,"code":1429}]' "$same" preview
bg case_ "fault 401 on www, preview" '[{"m":"getZoneRecords","sub":"www","n":-1,"code":401}]' "$same" preview
bg case_ "limit on a write, one new record, push" '[{"m":"addZoneRecord","n":-1,"code":429}]' "$same"',A("new","192.0.2.9")' push
noapex() { apex=''; case_ "$@"; }
withtxt() { txt=true; case_ "$@"; }
bg noapex "fault 401 on the nameservers alone, A of the apex out of the config, push" "$(ns 401)" "$same" push
bg noapex "no limit, A of the apex out of the config, push" '[]' "$same" push
bg withtxt "no limit, IGNORE(www, TXT), A of www out of the config, push" '[]' ',A("mail","192.0.2.3"),IGNORE("www","TXT")' push
bg withtxt "no limit, A and TXT of www out of the config, push" '[]' ',A("mail","192.0.2.3")' push
bg withtxt "no limit, NO_PURGE, one new record, push" '[]' ',A("www","192.0.2.2"),A("mail","192.0.2.3"),A("new","192.0.2.9"),NO_PURGE' push
extdns() { # BIND has a TXT of external-dns at the apex; one record changes while the nameservers fail
  start '[]' "$same"',DnsProvider(B)'; dc push >/dev/null
  echo '@ 300 IN TXT "heritage=external-dns,external-dns/owner=k8s"' >> zones/example.com.zone
  post fail "$(ns 401)"; conf ',A("www","192.0.2.9"),A("mail","192.0.2.3"),DnsProvider(B),IGNORE_EXTERNAL_DNS()'; dc push >/dev/null; code=$?
  printf 'fault 401 on the nameservers alone, IGNORE_EXTERNAL_DNS() with a TXT at the apex of BIND, one changed record, push\texit=%s; NS in the BIND file: %s; changed record there: %s\n' "$code" \
    "$(grep -cE '\sNS\s' zones/example.com.zone)" "$(grep -c '192.0.2.9' zones/example.com.zone)"; kill $srv
}
both() { # name, modifier: a record in BIND that IGNORE_EXTERNAL_DNS() keeps and the modifier too; another one changes
  start '[]' "$same"',DnsProvider(B)'; dc push >/dev/null
  printf 'ext 300 IN A 192.0.2.7\next 300 IN TXT "heritage=external-dns,external-dns/owner=k8s"\n' >> zones/example.com.zone
  conf ",A(\"www\",\"192.0.2.9\"),A(\"mail\",\"192.0.2.3\"),DnsProvider(B),IGNORE_EXTERNAL_DNS(),$2"; dc push >/dev/null; code=$?
  printf 'no limit, IGNORE_EXTERNAL_DNS() and %s keep the same record in BIND, another one changes, push\texit=%s; copies of the record in the BIND file: %s; changed record there: %s\n' "$1" "$code" \
    "$(grep -c '192.0.2.7' zones/example.com.zone)" "$(grep -c '192.0.2.9' zones/example.com.zone)"; kill $srv
}
bg extdns
bg both "IGNORE()" 'IGNORE("ext")'
bg both "NO_PURGE" 'NO_PURGE'
bg getzones
bg four
wait
cat "$w"/out*
exit 0
