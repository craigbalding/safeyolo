#!/bin/bash
set -euo pipefail
# shellcheck source=fixture.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixture.sh"
export SAFEYOLO_CHECK_WATCH=1
name="sy-connectivity-${run##*.}"
anchor="/usr/local/share/ca-certificates/$name.crt"
unit="$name.service"
trap 'sudo -n systemctl stop "$unit" 2>/dev/null || true; if sudo -n test -f "$anchor"; then sudo -n rm -f -- "$anchor"; sudo -n update-ca-certificates >/dev/null; fi' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$name" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout leaf.key -out leaf.csr 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile leaf.ext -out leaf.crt 2>/dev/null
sudo -n install -m 0644 ca.crt "$anchor"
sudo -n update-ca-certificates >/dev/null
cat > server.py <<'PY'
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import pathlib,ssl
seen=pathlib.Path("requests")
class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        with seen.open("a") as out:
            out.write(f"{self.command} {self.path}\n")
        self.send_response(302)
        self.send_header("Location","http://127.0.0.1:9/never")
        self.end_headers()
server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("leaf.crt","leaf.key")
server.socket=ctx.wrap_socket(server.socket,server_side=True)
pathlib.Path("port").write_text(str(server.server_port))
server.serve_forever()
PY
sudo -n systemd-run --quiet --unit="$unit" --uid="$(id -un)" --working-directory="$run" /usr/bin/python3 "$run/server.py"
for i in {1..20}; do [[ -s port ]] && break; sleep 1; done
port=$(cat port)
net=$(SAFEYOLO_EXPECT_BUDGET="8 calls" approve "$(printf '{"target":{"kind":"connectivity","host":"127.0.0.1","port":%s,"checks":["tcp","ping","tls","http"],"http_path":"/health","https":true},"ttl_seconds":300,"grant":{"mode":"timed","calls":8}}' "$port")" "HTTPS HEAD port $port /health" | tail -1)
for view in resolve route tcp ping tls http; do
    guest GET "/operator-actions/$net/connectivity_$view" > "$view.json"
done
guest GET "/operator-actions/$net/connectivity_http?path=/never" > query-denied.json && exit 1
cert=$(approve "$(printf '{"target":{"kind":"posture_certificate","host":"127.0.0.1","port":%s},"ttl_seconds":300}' "$port")" 'certificate expiry' | tail -1)
guest GET "/operator-actions/$cert/posture_certificate" > certificate.json
guest GET "/operator-actions/$cert/connectivity_tcp" > tcp-denied.json && exit 1
account=$(approve "$(printf '{"target":{"kind":"posture_service","unit":"%s"},"ttl_seconds":300}' "$unit")" 'configured service account' | tail -1)
guest GET "/operator-actions/$account/posture_account" > account.json
binding=$(approve "$(printf '{"target":{"kind":"posture_binding","address":"127.0.0.1","port":%s,"transport":"tcp"},"ttl_seconds":300}' "$port")" 'binding exposure' | tail -1)
guest GET "/operator-actions/$binding/posture_binding" > binding.json
guest GET "/operator-actions/$binding/bind_check" > bind-denied.json && exit 1
passive=$(approve '{"target":{"kind":"connectivity","host":"localhost","checks":[]},"ttl_seconds":300}' 'localhost resolution and route' | tail -1)
guest GET "/operator-actions/$passive/connectivity_resolve" > dns.json
guest GET "/operator-actions/$passive/connectivity_ping" > ping-denied.json && exit 1
python3 - "$unit" "$port" "$net" "$cert" "$account" "$binding" "$passive" <<'PY'
import collections,json,os,pathlib,pwd,sys
def load(name): return json.load(open(name+".json"))
def obs(name): return load(name)["observation"]
unit,port,*approvals=sys.argv[1:]
assert obs("resolve")["addresses"]==["127.0.0.1"]
assert "127.0.0.1" in obs("dns")["addresses"]
assert obs("route")["source_address"]=="127.0.0.1" and obs("route")["interface"]=="lo",obs("route")
assert obs("tcp")["connected"] and obs("ping")["reply"]
assert obs("tls")["verified"] and obs("tls")["expires_at"]
assert obs("tls")==obs("certificate")
assert obs("http")=={"peer":f"127.0.0.1:{port}","status":302,"redirect":True}
assert pathlib.Path("requests").read_text().splitlines()==["HEAD /health"]
assert obs("account")["configured_account"]==pwd.getpwuid(os.getuid()).pw_name and obs("account")["unit"]==unit
assert obs("binding")["listeners"]==[{"address":"127.0.0.1","port":int(port),"loopback":True,"socket_creation_service":unit}]
for entry in ("tcp-denied","bind-denied","ping-denied","query-denied"):
    assert "error" in load(entry),load(entry)
audit=pathlib.Path(os.environ["SAFEYOLO_INSTANCE_DIR"])/"logs/audit.jsonl"
entries=[json.loads(line) for line in audit.read_text().splitlines()]
reads=[entry["details"] for entry in entries if entry["event"]=="agent.host_inspection_read" and entry["details"]["approval_id"] in approvals]
assert collections.Counter(read["view"] for read in reads)=={
    "connectivity_resolve":2,"connectivity_route":1,"connectivity_tcp":1,"connectivity_ping":1,
    "connectivity_tls":1,"connectivity_http":1,"posture_certificate":1,"posture_account":1,"posture_binding":1},reads
assert all(read["outcome"]=="read" and "observation" not in read for read in reads)
print("Connectivity and posture passed approved host, port, path, operation, redirect, TLS, listener and audit checks")
PY
