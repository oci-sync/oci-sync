#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Local development: ./dev.sh up [signing] | down | destroy
set -eu
cd "$(dirname "$0")"
APP_UID=$(id -u) APP_GID=$(id -g)
export APP_UID APP_GID
umask 077
S=state
# Overridden by the tests, which have no Docker.
TOOL=${TOOL:-docker compose run --rm --no-deps -T tool}
BAO=${BAO:-docker compose exec -T openbao}
DAYS=825

random() { openssl rand -hex 16; }

# cert <name> <dns name> : a server certificate of the development CA
cert() {
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$S/$1.key" -subj "/CN=$2" -out "$S/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$2" > "$S/ext"
  openssl x509 -req -in "$S/$1.csr" -CA "$S/ca.pem" -CAkey "$S/ca.key" -CAcreateserial -days $DAYS -extfile "$S/ext" -out "$S/$1.pem" 2>/dev/null
}

zot() { # zot <file> <auth section> [<extensions section>]
  cat > "$S/$1.json" <<EOF
{"storage": {"rootDirectory": "/var/lib/registry"}, "log": {"level": "warn"},
 "http": {"address": "0.0.0.0", "port": "5000", "compat": ["docker2s2"], "tls": {"cert": "/state/$1.pem", "key": "/state/$1.key"}$2}${3:-}}
EOF
}

user() { # user <name> <uid> <group> <password>
  printf '[[users]]\n  name = "%s"\n  givenname = "%s"\n  mail = "%s@corp.test"\n  uidnumber = %s\n  primarygroup = %s\n  passsha256 = "%s"\n' \
    "$1" "$1" "$1" "$2" "$3" "$(printf %s "$4" | openssl dgst -sha256 -r | cut -d' ' -f1)"
}

init() {
  [ -f "$S/done" ] && return
  mkdir -p "$S/zot-data" "$S/upstream-data" "$S/openbao-data" "$S/builder-data" "$S/agent"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$S/ca.key" -subj "/O=OCI Sync/CN=Development CA" -days $DAYS -out "$S/ca.pem" 2>/dev/null
  cert api localhost; cert zot zot.test; cert upstream upstream.test; cert ldap ldap; cert openbao openbao; cert mail mail
  random > "$S/pg.pw"; random > "$S/app.pw"; random > "$S/zot.pw"; random > "$S/ldap.pw"; random > "$S/admin.pw"; random > "$S/user.pw"
  echo "postgres://owner:$(cat $S/pg.pw)@postgres:5432/ocisync?sslmode=disable" > "$S/owner.url"
  echo "postgres://oci_sync:$(cat $S/app.pw)@postgres:5432/ocisync?sslmode=disable" > "$S/app.url"
  echo "CREATE ROLE oci_sync LOGIN PASSWORD '$(cat $S/app.pw)';" > "$S/initdb.sql"
  # PostgreSQL reads these as another user. The directory itself is closed to others.
  chmod 644 "$S/pg.pw" "$S/initdb.sql"
  $TOOL keygen > "$S/hpke"
  sed -n 's/^OCISYNC_HPKE_PUBLIC_KEY=//p' "$S/hpke" > "$S/hpke.pub"
  sed -n 's/^OCISYNC_HPKE_PRIVATE_KEY=//p' "$S/hpke" > "$S/hpke.key"
  test -s "$S/hpke.pub"; test -s "$S/hpke.key"
  $TOOL htpasswd oci-sync < "$S/zot.pw" > "$S/htpasswd"
  test -s "$S/htpasswd"
  zot zot ', "auth": {"htpasswd": {"path": "/state/htpasswd"}}' ', "extensions": {"search": {"enable": true}, "ui": {"enable": true}}'
  zot upstream ''
  {
    printf '[ldap]\n  enabled = false\n[ldaps]\n  enabled = true\n  listen = "0.0.0.0:3893"\n  cert = "/state/ldap.pem"\n  key = "/state/ldap.key"\n[backend]\n  datastore = "config"\n  baseDN = "dc=corp,dc=test"\n'
    user svc 5000 5500 "$(cat $S/ldap.pw)"
    printf '    [[users.capabilities]]\n    action = "search"\n    object = "*"\n'
    n=5001; for u in olivia dave rita rene adam audrey; do user $u $n 5501 "$(cat $S/user.pw)"; n=$((n+1)); done
    printf '[[groups]]\n  name = "svc"\n  gidnumber = 5500\n[[groups]]\n  name = "people"\n  gidnumber = 5501\n'
  } > "$S/glauth.cfg"
  openssl rand -out "$S/seal.key" 32
  cat > "$S/openbao.hcl" <<EOF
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
  touch "$S/done"
}

# The agent keeps the builder's token fresh, signed in with the AppRole of keys().
agent() {
  mkdir -p "$S/agent"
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

# image builds the image from this checkout, or pulls IMAGE when it names another.
image() {
  if [ "${IMAGE:-oci-sync:dev}" = oci-sync:dev ]; then
    docker compose build tool
  else
    docker compose --profile tool pull tool
  fi
}

case "${1:-}" in
up)
  case "${2:-}" in
  signing) signing=yes ;;
  "") signing="" ;;
  *) echo "usage: $0 up [signing]" >&2; exit 2 ;;
  esac
  image
  init
  [ -s "$S/openbao-agent.hcl" ] || agent # a stack from before the agent
  docker compose up -d --wait postgres
  docker compose up -d zot upstream ldap mail
  if [ -n "$signing" ]; then
    docker compose --profile signing up -d openbao
    keys
    docker compose --profile signing up -d openbao-agent
  fi
  docker compose run --rm migrate
  docker compose run --rm -T --no-deps -e OCISYNC_DATABASE_URL_FILE=/state/app.url tool breakglass breakglass < "$S/admin.pw"
  docker compose up -d api builder
  cat <<EOF

OCI Sync runs at https://localhost:8443 (its CA: deploy/compose/state/ca.pem)

  Administrator    breakglass / $(cat $S/admin.pw)
  Everyone else    olivia, dave, rita, rene, adam, audrey / $(cat $S/user.pw)
  Upstream to try  upstream.test:5000 here, localhost:5001 from this machine, no sign-in, direct, private addresses, CA in state/ca.pem
EOF
  if [ -n "$signing" ]; then
    echo "  Signing key      Vault transit, transit/dev@1, chain in deploy/compose/state/signing-chain.pem"
  else
    echo "  Signing          no key service: turn signing off (Platform → Signing and trust), or ./dev.sh up signing"
  fi
  ;;
down) docker compose --profile tool --profile signing down ;;
destroy)
  echo "This deletes the development database, registries, keys and passwords."
  printf 'Type "destroy" to go on: '
  read -r answer
  [ "$answer" = destroy ] || exit 1
  docker compose --profile tool --profile signing down -v
  echo "Now delete deploy/compose/state yourself."
  ;;
init) init ;;
keys) keys ;;
*) echo "usage: $0 up [signing] | down | destroy" >&2; exit 2 ;;
esac
