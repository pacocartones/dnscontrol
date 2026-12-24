#!/usr/bin/env bash
# The real binary against local fakes of the two APIs. One line per case.
set -u
w=$(mktemp -d)
go build -o "$w/dnscontrol" . >&2 || { printf 'build\tfailed\n'; exit 0; }
cd "$w"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost >/dev/null 2>&1
cat > srv.py <<'P'
import json, ssl, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
KEY = {"keyData": {"flags": 257, "protocol": 3, "algorithm": 8, "publicKey": "AwEAAQ=="}, "keyTag": 1}
S = {"mode": "off", "signed": False, "ds": [], "ksk": True, "recs": [], "hrecs": [], "log": []}
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def out(self, o):
        b = json.dumps(o).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/log": return self.out(S["log"])
        if p.endswith("/recordsets"):
            return self.out({"metadata": {"totalElements": len(S["recs"])}, "recordsets": S["recs"]})
        if p.endswith("/zones"):
            return self.out({"metadata": {"totalElements": 1}, "zones": [{"zone": "example.com", "type": "PRIMARY", "signAndServe": S["signed"], "contractId": "C"}]})
        if p.endswith("/authorities"):
            return self.out({"contracts": [{"contractId": "C", "authorities": ["a1.akam.net."]}]})
        self.out({"zone": "example.com", "type": "PRIMARY", "signAndServe": S["signed"], "contractId": "C"})
    def do_PUT(self):
        b = self.body()
        S["signed"] = b["signAndServe"]; S["log"].append("PUT zone signAndServe=%s" % b["signAndServe"])
        self.out(b)
    def do_POST(self):
        b = self.body(); m = self.path.split("/")[-1]
        if m == "reset":
            S.update(mode="automatic" if b["signed"] else "off", signed=b["signed"], ksk=b["ksk"],
                     ds=[KEY] if b["signed"] else [], log=[],
                     recs=[{"name": "www.example.com", "type": "A", "ttl": 300, "rdata": ["192.0.2.1"]}],
                     hrecs=[{"id": "r1", "name": "www.example.com", "type": "A", "ttl": 300, "content": "192.0.2.1"}])
            return self.out({})
        if m == "clearlog":
            S["log"] = []
            return self.out({})
        zc = {"id": "1", "name": "example.com", "type": "NATIVE", "dnsSecMode": S["mode"],
              "soaValues": {"refresh": 86400, "retry": 7200, "expire": 3600000, "negativeTtl": 900, "ttl": 86400}}
        data = []
        if m == "zoneConfigsFind": data = [zc]
        elif m == "zonesFind": data = [{"zoneConfig": zc, "records": S["hrecs"]}]
        elif m == "dnsSecOptionsFind": data = [{"nsecMode": "nsec3", "publishKsk": S["ksk"], "keys": [KEY]}]
        elif m == "domainsFind": data = [{"name": "example.com", "nameservers": [], "dnsSecEntries": S["ds"]}]
        elif m == "zoneUpdate":
            S["mode"] = b["zoneConfig"]["dnsSecMode"]
            add = b.get("recordsToAdd") or []
            for r in add: S["hrecs"].append(dict(r, id="r%d" % (len(S["hrecs"]) + 1)))
            if b.get("dnsSecOptions"): S["ksk"] = b["dnsSecOptions"]["publishKsk"]
            S["log"].append("zoneUpdate dnsSecMode=%s add=%d" % (S["mode"], len(add)))
        elif m == "dnsSecKeyModify":
            S["ds"] = []
            S["log"].append("dnsSecKeyModify remove=%d" % len(b.get("remove") or []))
        self.out({"status": "success", "errors": [], "response": {"data": data}})
a = ThreadingHTTPServer(("127.0.0.1", 18080), H)
b = ThreadingHTTPServer(("127.0.0.1", 18443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain("c.pem", "k.pem")
b.socket = c.wrap_socket(b.socket, server_side=True)
threading.Thread(target=a.serve_forever, daemon=True).start()
b.serve_forever()
P
python3 srv.py >srv.log 2>&1 &
srv=$!
for _ in $(seq 50); do curl -s http://127.0.0.1:18080/log >/dev/null && break; sleep 0.1; done
cat > creds.json <<'J'
{"none":{"TYPE":"NONE"},
 "HOSTINGDE":{"TYPE":"HOSTINGDE","authToken":"x","baseURL":"http://127.0.0.1:18080"},
 "AKAMAIEDGEDNS":{"TYPE":"AKAMAIEDGEDNS","host":"localhost:18443","client_token":"a","client_secret":"b","access_token":"c","contract_id":"C","group_id":"1"}}
J
post() { curl -s -X POST -d "$2" "http://127.0.0.1:18080/$1" >/dev/null; }
run() { # provider command modifier defaults extra
  printf 'var R=NewRegistrar("none");var P=NewDnsProvider("%s");\n%s\nD("example.com",R,DnsProvider(P,0),%s A("www","192.0.2.1",TTL(300))%s);\n' "$1" "$4" "${3:+$3,}" "$5" > dnsconfig.js
  out=$(SSL_CERT_FILE=$w/c.pem timeout 40 ./dnscontrol "$2" 2>&1)
  code=$?
  printf 'exit=%s; screen: %s; calls: %s' "$code" \
    "$(grep -iE 'dnssec|error|fail|panic|publishKsk|does not yet exist|^Done' <<<"$out" | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | tr '\n' '/')" \
    "$(curl -s http://127.0.0.1:18080/log)"
}
case_() { # name provider command modifier signed defaults extra ksk
  post reset "{\"signed\":$5,\"ksk\":${8:-true}}"
  printf '%s: %s\t%s\n' "$2" "$1" "$(run "$2" "$3" "$4" "${6:-}" "${7:-}")"
}
for p in AKAMAIEDGEDNS HOSTINGDE; do
  case_ "signed, nothing set, preview" $p preview "" true
  case_ "signed, nothing set, push" $p push "" true
  post clearlog '{}'
  printf '%s: the same, second push\t%s\n' $p "$(run $p push "" "" "")"
  case_ "signed, AUTODNSSEC_ON, push" $p push AUTODNSSEC_ON true
  case_ "signed, AUTODNSSEC_OFF, push" $p push AUTODNSSEC_OFF true
  post clearlog '{}'
  printf '%s: AUTODNSSEC_OFF, second push\t%s\n' $p "$(run $p push AUTODNSSEC_OFF "" "")"
  case_ "signed, DEFAULTS(AUTODNSSEC_ON), push" $p push "" true "DEFAULTS(AUTODNSSEC_ON);"
  case_ "signed, DEFAULTS(AUTODNSSEC_OFF), push" $p push "" true "DEFAULTS(AUTODNSSEC_OFF);"
  case_ "unsigned, nothing set, push" $p push "" false
  case_ "unsigned, AUTODNSSEC_ON, push" $p push AUTODNSSEC_ON false
  case_ "unsigned, AUTODNSSEC_OFF, push" $p push AUTODNSSEC_OFF false
done
case_ "signed, nothing set, one new record, push" HOSTINGDE push "" true "" ',A("new","192.0.2.2",TTL(300))'
case_ "signed, publishKsk false, nothing set, push" HOSTINGDE push "" true "" "" false
case_ "signed, publishKsk false, AUTODNSSEC_ON, push" HOSTINGDE push AUTODNSSEC_ON true "" "" false
kill $srv
