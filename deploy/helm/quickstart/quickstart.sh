#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# OCI Sync on a test cluster, such as kind: ./quickstart.sh up | down | render
# Not for production: ../oci-sync/README.md explains a real installation.
set -eu
cd "$(dirname "$0")"
umask 077
NS=oci-sync # values.yaml names it
S=state
IMAGE=${IMAGE:-ghcr.io/oci-sync/oci-sync:main}
# Overridden by the tests, which have no cluster and no Docker.
TOOL=${TOOL:-docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges $IMAGE}
KUBECTL=${KUBECTL:-kubectl}
HELM=${HELM:-helm}
DAYS=825

random() { openssl rand -hex 16; }
b64() { openssl base64 -A < "$1"; }

# cert <name> <dns names...>: a server certificate of the quickstart CA
cert() {
  n=$1; shift
  san=""; for d in "$@"; do san="${san}DNS:$d,"; done
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$S/$n.key" -subj "/CN=$1" -out "$S/$n.csr" 2>/dev/null
  printf 'subjectAltName=%sDNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$san" > "$S/ext"
  openssl x509 -req -in "$S/$n.csr" -CA "$S/ca.pem" -CAkey "$S/ca.key" -CAcreateserial -days $DAYS -extfile "$S/ext" -out "$S/$n.pem" 2>/dev/null
}

user() { # user <name> <uid> <group> <password>
  printf '[[users]]\n  name = "%s"\n  givenname = "%s"\n  mail = "%s@corp.test"\n  uidnumber = %s\n  primarygroup = %s\n  passsha256 = "%s"\n' \
    "$1" "$1" "$1" "$2" "$3" "$(printf %s "$4" | openssl dgst -sha256 -r | cut -d' ' -f1)"
}

# init makes certificates, passwords and keys once, in ./state.
init() {
  [ -f "$S/done" ] && return
  mkdir -p "$S"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$S/ca.key" -subj "/O=OCI Sync/CN=Quickstart CA" -days $DAYS -out "$S/ca.pem" 2>/dev/null
  cert api oci-sync-api oci-sync-api.$NS.svc
  cert zot zot.$NS.svc zot
  cert ldap ldap.$NS.svc ldap
  random > "$S/pg.pw"; random > "$S/app.pw"; random > "$S/zot.pw"; random > "$S/ldap.pw"; random > "$S/admin.pw"; random > "$S/user.pw"
  $TOOL keygen > "$S/hpke"
  sed -n 's/^OCISYNC_HPKE_PUBLIC_KEY=//p' "$S/hpke" > "$S/hpke.pub"
  sed -n 's/^OCISYNC_HPKE_PRIVATE_KEY=//p' "$S/hpke" > "$S/hpke.key"
  test -s "$S/hpke.pub"; test -s "$S/hpke.key"
  $TOOL htpasswd oci-sync < "$S/zot.pw" > "$S/htpasswd"
  test -s "$S/htpasswd"
  touch "$S/done"
}

# secret <name> <type> <key=file>...: a Secret, as YAML
secret() {
  printf -- '---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n  labels: {app.kubernetes.io/part-of: oci-sync-quickstart}\ntype: %s\ndata:\n' "$1" "$2"
  shift 2
  for kv in "$@"; do printf '  %s: %s\n' "${kv%%=*}" "$(b64 "${kv#*=}")"; done
}

# render writes state/secrets.yaml: everything the chart and services.yaml read.
render() {
  init
  db=postgres.$NS.svc:5432/ocisync?sslmode=disable
  printf 'postgres://owner:%s@%s' "$(cat $S/pg.pw)" "$db" > "$S/owner.url"
  printf 'postgres://oci_sync:%s@%s' "$(cat $S/app.pw)" "$db" > "$S/app.url"
  printf "CREATE ROLE oci_sync LOGIN PASSWORD '%s';\n" "$(cat $S/app.pw)" > "$S/role.sql"
  printf 'oci-sync' > "$S/registry.user"
  cat > "$S/zot.json" <<EOF
{"storage": {"rootDirectory": "/var/lib/registry"}, "log": {"level": "warn"},
 "http": {"address": "0.0.0.0", "port": "5000", "compat": ["docker2s2"], "tls": {"cert": "/etc/quickstart/tls.crt", "key": "/etc/quickstart/tls.key"},
  "auth": {"htpasswd": {"path": "/etc/quickstart/htpasswd"}}}}
EOF
  {
    printf '[ldap]\n  enabled = false\n[ldaps]\n  enabled = true\n  listen = "0.0.0.0:3893"\n  cert = "/etc/quickstart/tls.crt"\n  key = "/etc/quickstart/tls.key"\n[backend]\n  datastore = "config"\n  baseDN = "dc=corp,dc=test"\n'
    user svc 5000 5500 "$(cat $S/ldap.pw)"
    printf '    [[users.capabilities]]\n    action = "search"\n    object = "*"\n'
    n=5001; for u in olivia dave rita rene adam audrey; do user $u $n 5501 "$(cat $S/user.pw)"; n=$((n+1)); done
    printf '[[groups]]\n  name = "svc"\n  gidnumber = 5500\n[[groups]]\n  name = "people"\n  gidnumber = 5501\n'
  } > "$S/glauth.cfg"
  {
    secret oci-sync-migrate Opaque DATABASE_URL="$S/owner.url"
    secret oci-sync-api Opaque DATABASE_URL="$S/app.url" LDAP_BIND_PASSWORD="$S/ldap.pw" HPKE_PUBLIC_KEY="$S/hpke.pub"
    secret oci-sync-builder Opaque DATABASE_URL="$S/app.url" REGISTRY_USER="$S/registry.user" REGISTRY_PASSWORD="$S/zot.pw" HPKE_PRIVATE_KEY="$S/hpke.key"
    secret oci-sync-tls kubernetes.io/tls tls.crt="$S/api.pem" tls.key="$S/api.key"
    secret quickstart-postgres Opaque pg.pw="$S/pg.pw" role.sql="$S/role.sql"
    secret quickstart-zot Opaque zot.json="$S/zot.json" htpasswd="$S/htpasswd" tls.crt="$S/zot.pem" tls.key="$S/zot.key"
    secret quickstart-ldap Opaque glauth.cfg="$S/glauth.cfg" tls.crt="$S/ldap.pem" tls.key="$S/ldap.key"
    printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: quickstart-ca\n  labels: {app.kubernetes.io/part-of: oci-sync-quickstart}\ndata:\n  ca.pem: |\n'
    sed 's/^/    /' "$S/ca.pem"
  } > "$S/secrets.yaml"
}

# image sets the chart's image to IMAGE: repository and tag, or digest.
image() {
  case "$IMAGE" in
  *@*) echo "--set image.repository=${IMAGE%@*} --set image.digest=${IMAGE#*@}" ;;
  *) echo "--set image.repository=${IMAGE%:*} --set image.tag=${IMAGE##*:}" ;;
  esac
}

case "${1:-}" in
up)
  render
  $KUBECTL get namespace $NS > /dev/null 2>&1 || $KUBECTL create namespace $NS
  $KUBECTL label --overwrite namespace $NS pod-security.kubernetes.io/enforce=restricted > /dev/null
  $KUBECTL -n $NS apply -f "$S/secrets.yaml" -f services.yaml
  $KUBECTL -n $NS rollout status deploy/quickstart-postgres deploy/quickstart-zot deploy/quickstart-ldap --timeout=5m
  # shellcheck disable=SC2046 # image prints separate arguments
  $HELM upgrade --install oci-sync ../oci-sync -n $NS -f values.yaml $(image)
  $KUBECTL -n $NS rollout status deploy/oci-sync-api --timeout=5m
  $KUBECTL -n $NS exec -i deploy/oci-sync-api -- /oci-sync breakglass breakglass < "$S/admin.pw"
  cat <<EOF

OCI Sync runs in the namespace $NS. To open it:

  kubectl -n $NS port-forward svc/oci-sync-api 8443:443
  https://localhost:8443 (its CA: deploy/helm/quickstart/state/ca.pem)

  Administrator    breakglass / $(cat $S/admin.pw)
  Everyone else    olivia, dave, rita, rene, adam, audrey / $(cat $S/user.pw)
  Signing          no key service: turn signing off (Platform → Signing and trust)
EOF
  ;;
down)
  $HELM uninstall oci-sync -n $NS || true
  $KUBECTL -n $NS delete --ignore-not-found -f services.yaml
  $KUBECTL -n $NS delete --ignore-not-found secret,configmap -l app.kubernetes.io/part-of=oci-sync-quickstart
  echo "The builder's volume stays: kubectl -n $NS delete pvc --all deletes it. Delete deploy/helm/quickstart/state yourself."
  ;;
render) render ;;
*) echo "usage: $0 up | down | render" >&2; exit 2 ;;
esac
