#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Local development: ./dev.sh up [signing] | down | destroy | env
# The minimal evaluation needs none of this: docker compose up.
set -eu
cd "$(dirname "$0")"
umask 077
S=state

# Everything lives in ./state, as this user, so that it can be read from here; and
# every development service is switched on.
dev_env() {
  cat <<EOF
APP_UID=$(id -u)
APP_GID=$(id -g)
STATE=./$S
ZOT_DATA=./$S/zot-data
UPSTREAM_DATA=./$S/upstream-data
BUILDER_DATA=./$S/builder-data
OPENBAO_DATA=./$S/openbao-data
AGENT=./$S/agent
ADMIN_USERNAME=breakglass
ADMIN_PASSWORD_FILE=/state/admin.pw
LDAP_ENABLED=true
LDAP_URL=ldaps://ldap:3893
LDAP_BIND_DN=cn=svc,ou=svc,dc=corp,dc=test
LDAP_BASE_DN=dc=corp,dc=test
LDAP_USER_FILTER=(&(objectClass=posixAccount)(uid=%s))
EMAIL_ENABLED=true
SMTP_HOST=mail
SMTP_PORT=1025
SMTP_FROM=oci-sync@corp.test
EOF
}
set -a
eval "$(dev_env | sed "s/=\(.*\)/='\1'/")"
set +a

# Overridden by the tests, which have no Docker.
INIT=${INIT:-docker compose run --rm --no-deps -T init}
BAO=${BAO:-docker compose exec -T openbao}
DAYS=825

random() { openssl rand -hex 16; }
have() { [ -s "$S/$1" ]; }

# cert <name> <dns name> : a server certificate of the CA that init made
cert() {
  have "$1.pem" && return
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$S/$1.key" -subj "/CN=$2" -out "$S/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$2" > "$S/ext"
  openssl x509 -req -in "$S/$1.csr" -CA "$S/ca.pem" -CAkey "$S/ca.key" -CAcreateserial -days $DAYS -extfile "$S/ext" -out "$S/$1.pem" 2>/dev/null
}

user() { # user <name> <uid> <group> <password>
  printf '[[users]]\n  name = "%s"\n  givenname = "%s"\n  mail = "%s@corp.test"\n  uidnumber = %s\n  primarygroup = %s\n  passsha256 = "%s"\n' \
    "$1" "$1" "$1" "$2" "$3" "$(printf %s "$4" | openssl dgst -sha256 -r | cut -d' ' -f1)"
}

# init lets `oci-sync init` make what the evaluation needs, then adds, once, what
# the development services need. Nothing that exists is made again.
init() {
  mkdir -p "$S/zot-data" "$S/upstream-data" "$S/openbao-data" "$S/builder-data" "$S/agent"
  $INIT
  # A state from before init kept its registry elsewhere.
  for f in zot upstream; do
    if [ -f "$S/$f.json" ] && grep -q /var/lib/registry "$S/$f.json"; then sed -i 's|/var/lib/registry|/home/nonroot|' "$S/$f.json"; fi
  done
  cert upstream upstream.test; cert ldap ldap; cert openbao openbao; cert mail mail
  have ldap.pw || random > "$S/ldap.pw"
  have admin.pw || openssl rand -hex 12 > "$S/admin.pw"
  have user.pw || random > "$S/user.pw"
  have upstream.json || cat > "$S/upstream.json" <<EOF
{"storage": {"rootDirectory": "/home/nonroot"}, "log": {"level": "warn"},
 "http": {"address": "0.0.0.0", "port": "5000", "compat": ["docker2s2"], "tls": {"cert": "/state/upstream.pem", "key": "/state/upstream.key"}}}
EOF
  have glauth.cfg || {
    printf '[ldap]\n  enabled = false\n[ldaps]\n  enabled = true\n  listen = "0.0.0.0:3893"\n  cert = "/state/ldap.pem"\n  key = "/state/ldap.key"\n[backend]\n  datastore = "config"\n  baseDN = "dc=corp,dc=test"\n'
    user svc 5000 5500 "$(cat $S/ldap.pw)"
    printf '    [[users.capabilities]]\n    action = "search"\n    object = "*"\n'
    n=5001; for u in olivia dave rita rene adam audrey; do user $u $n 5501 "$(cat $S/user.pw)"; n=$((n+1)); done
    printf '[[groups]]\n  name = "svc"\n  gidnumber = 5500\n[[groups]]\n  name = "people"\n  gidnumber = 5501\n'
  } > "$S/glauth.cfg"
  have seal.key || openssl rand -out "$S/seal.key" 32
  have openbao.hcl || cat > "$S/openbao.hcl" <<EOF
storage "raft" {
  path = "/var/lib/openbao"
  node_id = "dev"
}
api_addr = "https://openbao:8200"
cluster_addr = "https://openbao:8201"
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/state/openbao.pem"
  tls_key_file = "/state/openbao.key"
}
seal "static" {
  current_key_id = "dev"
  current_key = "file:///state/seal.key"
}
EOF
  agent
}

# The agent keeps the builder's token fresh, signed in with the AppRole of keys().
agent() {
  have openbao-agent.hcl && return
  cat > "$S/openbao-agent.hcl" <<EOF
auto_auth {
  method "approle" {
    config = {
      role_id_file_path = "/state/openbao-role-id"
      secret_id_file_path = "/state/openbao-secret-id"
      remove_secret_id_file_after_reading = false
    }
  }
  sink "file" {
    config = {
      path = "/agent/token"
    }
  }
}
EOF
}

# The key service, once: a key that cannot be exported, and an AppRole that can
# only sign. A stack from before the AppRole keeps its key and gets one.
keys() {
  [ -s "$S/openbao-secret-id" ] && return
  if ! [ -s "$S/openbao.init" ]; then
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      $BAO bao operator init -format=json -recovery-shares=1 -recovery-threshold=1 > "$S/openbao.init" 2>/dev/null && break
      sleep 1
    done
  fi
  ROOT=$(sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p' "$S/openbao.init")
  [ -n "$ROOT" ] || { echo "OpenBao did not start" >&2; exit 1; }
  sleep 2
  bao() { $BAO env BAO_TOKEN="$ROOT" bao "$@"; }
  [ -s "$S/dev.pub" ] || signer
  bao auth list | grep -q '^approle/' || bao auth enable approle > /dev/null
  bao write auth/approle/role/builder token_policies=builder token_no_default_policy=true token_ttl=1h token_max_ttl=24h > /dev/null
  bao read -field=role_id auth/approle/role/builder/role-id > "$S/openbao-role-id"
  bao write -f -field=secret_id auth/approle/role/builder/secret-id > "$S/openbao-secret-id.new"
  mv "$S/openbao-secret-id.new" "$S/openbao-secret-id"
}

# A transit key, a policy that can only sign with it, and a certificate for it
# from a development CA.
signer() {
  bao secrets enable transit > /dev/null
  bao write -f transit/keys/dev type=ecdsa-p256 > /dev/null
  echo 'path "transit/sign/*" { capabilities = ["update"] }' | bao policy write builder - > /dev/null
  bao read -field=keys -format=json transit/keys/dev | sed -n 's/.*"public_key": *"\([^"]*\)".*/\1/p' | sed 's/\\n/\n/g' > "$S/dev.pub"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$S/signing-ca.key" -subj "/C=CH/ST=ZH/O=OCI Sync/CN=Development signing CA" -days $DAYS \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign" -out "$S/signing-ca.pem" 2>/dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj "/C=CH/ST=ZH/O=OCI Sync/CN=Development signer" -out "$S/dev.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > "$S/ext"
  openssl x509 -req -in "$S/dev.csr" -force_pubkey "$S/dev.pub" -CA "$S/signing-ca.pem" -CAkey "$S/signing-ca.key" -CAcreateserial -days 365 -extfile "$S/ext" -out "$S/dev.crt" 2>/dev/null
  cat "$S/dev.crt" "$S/signing-ca.pem" > "$S/signing-chain.pem"
}

case "${1:-}" in
up)
  case "${2:-}" in
  signing) signing=yes ;;
  "") signing="" ;;
  *) echo "usage: $0 up [signing]" >&2; exit 2 ;;
  esac
  if [ -n "$signing" ]; then
    SIGNING_ENABLED=true BAO_ADDR=https://openbao:8200
    export SIGNING_ENABLED BAO_ADDR
  fi
  # Builds this checkout, unless IMAGE names another image.
  if [ "${IMAGE:-oci-sync:dev}" = oci-sync:dev ]; then docker compose build init; else docker compose pull init; fi
  init
  docker compose --profile dev up -d --wait postgres zot upstream ldap mail
  if [ -n "$signing" ]; then
    docker compose --profile signing up -d openbao
    keys
    docker compose --profile signing up -d openbao-agent
  fi
  docker compose up -d api builder
  cat <<EOF

OCI Sync runs at https://localhost:8443 (its CA: deploy/compose/state/ca.pem)

  Administrator    breakglass / $(cat $S/admin.pw)
  Everyone else    olivia, dave, rita, rene, adam, audrey / $(cat $S/user.pw)
  Upstream to try  upstream.test:5000 here, localhost:5001 from this machine, no sign-in, direct, private addresses, CA in state/ca.pem
  Mail             http://localhost:8025
EOF
  if [ -n "$signing" ]; then
    echo "  Signing key      Vault transit, transit/dev@1, chain in deploy/compose/state/signing-chain.pem"
  else
    echo "  Signing          off (evaluation mode): ./dev.sh up signing turns it on, with OpenBao"
  fi
  ;;
down) docker compose --profile dev --profile tool --profile signing down ;;
destroy)
  echo "This deletes the development database, registries, keys and passwords."
  printf 'Type "destroy" to go on: '
  read -r answer
  [ "$answer" = destroy ] || exit 1
  docker compose --profile dev --profile tool --profile signing down -v
  echo "Now delete deploy/compose/state yourself."
  ;;
env) dev_env ;;
init) init ;;
keys) keys ;;
*) echo "usage: $0 up [signing] | down | destroy | env" >&2; exit 2 ;;
esac
