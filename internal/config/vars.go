// SPDX-License-Identifier: Apache-2.0

package config

// Var is one environment variable. Load takes its default from here, and
// `make docs-config` renders the configuration reference from this table, so
// the two cannot drift: a test fails when Load reads a variable that is not
// here, or when one here is read by nothing.
type Var struct {
	Name string // without the OCISYNC_ prefix
	// Role says who reads it: API, Builder, Both, Migrate or Sidecar.
	Role string
	Type string
	// Default is what Load uses when the variable is not set. Shown, when
	// given, is what the reference says instead: a default that is applied
	// elsewhere, or that reads better in words.
	Default, Shown string
	// Switch names the switch that must be true for this variable to be set.
	Switch string
	// Secret: best given as OCISYNC_X_FILE. NoFile: read directly, so there
	// is no OCISYNC_X_FILE.
	Secret, NoFile bool
	Doc            string
	// See links to the page that explains it, if any.
	See *See
}

// See is a page of the documentation, by its path under docs/content.
type See struct{ Title, Page string }

// Who reads a variable. Migrate is `oci-sync migrate`; Sidecar is the PKCS#11
// sidecar, oci-sync-p11.
const (
	Both    = "both"
	Migrate = "migrate"
	Sidecar = "sidecar"
)

var (
	switches  = &See{"Switches", "/concepts/switches"}
	signing   = &See{"Enable signing", "/guides/signing"}
	malware   = &See{"Malware scanning", "/guides/malware-scanning"}
	secrets   = &See{"Secrets", "/guides/secrets"}
	databases = &See{"Vulnerability databases", "/guides/vulnerability-databases"}
	attest    = &See{"Admission attestation", "/concepts/admission-attestation"}
	ldapGroup = &See{"Roles and separation of duties", "/concepts/roles"}
	hsm       = &See{"HSM (PKCS#11)", "/guides/signing#hsm-pkcs11"}
)

// Vars is every variable OCI Sync reads, in the order of the reference.
var Vars = []Var{
	// Both
	{Name: "DATABASE_URL", Role: Both, Type: "URL", Secret: true, Doc: "PostgreSQL, as the service role, not the owner. Required. `oci-sync migrate` takes the owner's instead."},
	{Name: "CA_FILE", Role: Both, Type: "file path", NoFile: true, See: &See{"Enterprise CA", "/guides/enterprise-ca"},
		Doc: "Root CAs, PEM, that every connection trusts besides the system's: your enterprise CA. `oci-sync migrate` reads it as well. A service's own CA, such as `OCISYNC_LDAP_CA_FILE`, replaces both for that service."},
	{Name: "LOG_LEVEL", Role: Both, Type: "`debug`, `info`, `warn` or `error`", Default: "info", NoFile: true,
		Doc: "The least severe level logged. `warn` leaves out the line of each request. `oci-sync migrate` and the PKCS#11 sidecar read it as well."},
	{Name: "REGISTRY_HOST", Role: Both, Type: "host", Default: "registry.internal", Doc: "The internal registry."},
	{Name: "METRICS_LISTEN", Role: Both, Type: "address", Default: ":9090", Doc: "Serves `/metrics`, `/healthz` and `/readyz`. Never expose it."},
	{Name: "SECRETS_PROVIDER", Role: Both, Type: "`hpke`, `vault` or `awskms`", Default: "hpke", See: secrets,
		Doc: "How registry credentials are encrypted. `hpke`: the API has the public half, the builder the private one. `vault`: Vault or OpenBao transit, the API encrypts and the builder decrypts. `awskms`: AWS KMS."},
	{Name: "VAULT_ADDR", Role: Both, Type: "URL", Doc: "For `vault`."},
	{Name: "VAULT_CA_FILE", Role: Both, Type: "file path", Shown: "system", Doc: "For `vault`."},
	{Name: "VAULT_MOUNT", Role: Both, Type: "string", Default: "transit", Doc: "For `vault`: the transit engine's mount."},
	{Name: "VAULT_KEY", Role: Both, Type: "string", Default: "oci-sync", Doc: "For `vault`: the transit key's name."},
	{Name: "VAULT_TOKEN_PATH", Role: Both, Type: "file path", Doc: "For `vault`: the file that holds the token."},
	{Name: "KMS_KEY_ID", Role: Both, Type: "string", Doc: "For `awskms`."},
	{Name: "KMS_REGION", Role: Both, Type: "string", Doc: "For `awskms`."},
	{Name: "TAG_TTL", Role: Both, Type: "duration", Default: "1h", Doc: "How long a tag list is reused. At least `1m`."},

	// API
	{Name: "LISTEN", Role: API, Type: "address", Default: ":8443", Doc: "Where the API and the web interface listen."},
	{Name: "TLS_CERT", Role: API, Type: "file path", Doc: "The API's certificate. Required, unless `OCISYNC_INSECURE_HTTP`. Read at start: restart after renewing."},
	{Name: "TLS_KEY", Role: API, Type: "file path", Doc: "Its private key."},
	{Name: "INSECURE_HTTP", Role: API, Type: "bool", Default: "false", Doc: "`true` serves plain HTTP. Development only."},
	{Name: "TRUSTED_PROXIES", Role: API, Type: "list of networks", Doc: "Networks whose `X-Forwarded-For` is believed, separated by commas or spaces."},
	{Name: "HPKE_PUBLIC_KEY", Role: API, Type: "string", Secret: true, See: secrets, Doc: "For `hpke`: the public half that `oci-sync keygen` prints. The API refuses to start with the private one."},
	{Name: "ADMIN_USERNAME", Role: API, Type: "string", Default: "admin", Doc: "The local administrator, made at the first start if no local account exists."},
	{Name: "ADMIN_PASSWORD", Role: API, Type: "string", Secret: true,
		Doc: "Its password, 16 characters or more. Empty: generated, and logged once. Given for an existing account of that name, it replaces its password."},
	{Name: "LDAP_ENABLED", Role: API, Type: "bool", Default: "false", See: switches, Doc: "Switch of the directory. Off: the local administrator is the only account."},
	{Name: "OIDC_ENABLED", Role: Both, Type: "bool", Default: "false", Doc: "Reserved: OIDC sign-in is on the roadmap, and `true` is refused."},
	{Name: "LDAP_URL", Role: API, Type: "URL", Switch: "LDAP_ENABLED", Doc: "`ldaps://`, or `ldap://` with StartTLS. Required with the directory."},
	{Name: "LDAP_CA_FILE", Role: API, Type: "file path", Shown: "system", Switch: "LDAP_ENABLED", Doc: "The directory's CA."},
	{Name: "LDAP_BIND_DN", Role: API, Type: "DN", Switch: "LDAP_ENABLED", Doc: "The service account that searches. Required."},
	{Name: "LDAP_BIND_PASSWORD", Role: API, Type: "string", Switch: "LDAP_ENABLED", Secret: true, Doc: "Its password. Required."},
	{Name: "LDAP_BASE_DN", Role: API, Type: "DN", Switch: "LDAP_ENABLED", Doc: "Where people are. Required."},
	{Name: "LDAP_USER_FILTER", Role: API, Type: "LDAP filter", Default: "(&(objectClass=person)(uid=%s))", Switch: "LDAP_ENABLED",
		Doc: "Finds a user by name, with `%s` once. Active Directory: `(&(objectClass=user)(sAMAccountName=%s))`."},
	{Name: "LDAP_USERNAME_ATTR", Role: API, Type: "attribute", Default: "uid", Switch: "LDAP_ENABLED", Doc: "The user's name."},
	{Name: "LDAP_DISPLAY_NAME_ATTR", Role: API, Type: "attribute", Default: "cn", Switch: "LDAP_ENABLED", Doc: "The name shown."},
	{Name: "LDAP_EMAIL_ATTR", Role: API, Type: "attribute", Default: "mail", Switch: "LDAP_ENABLED", Doc: "Where notifications go."},
	{Name: "LDAP_GROUP_BASE_DN", Role: API, Type: "DN", Switch: "LDAP_ENABLED", See: ldapGroup, Doc: "Where groups are. Empty: groups are off."},
	{Name: "LDAP_GROUP_FILTER", Role: API, Type: "LDAP filter", Default: "(&(objectClass=groupOfNames)(cn=%s))", Switch: "LDAP_ENABLED",
		Doc: "Finds a group by its name. Active Directory: `(&(objectClass=group)(cn=%s))`."},
	{Name: "LDAP_MEMBER_FILTER", Role: API, Type: "LDAP filter", Default: "(&(objectClass=groupOfNames)(member=%s))", Switch: "LDAP_ENABLED",
		Doc: "Finds a user's groups by the user's DN. Active Directory, with nested groups: `(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))`."},
	{Name: "LDAP_GROUP_NAME_ATTR", Role: API, Type: "attribute", Default: "cn", Switch: "LDAP_ENABLED", Doc: "A group's name."},

	// Builder
	{Name: "REGISTRY_AUTH", Role: Builder, Type: "`basic`, `ecr` or `gcp`", Default: "basic",
		Doc: "How the builder signs in to the internal registry: `basic` with the user and password below (also ACR, and Google with `_json_key`), `ecr` with its AWS identity (IRSA), `gcp` with its Google default credentials (workload identity)."},
	{Name: "REGISTRY_USER", Role: Builder, Type: "string", Doc: "Required with `basic`, and only then: the account that pushes."},
	{Name: "REGISTRY_PASSWORD", Role: Builder, Type: "string", Secret: true, Doc: "Its password or token."},
	{Name: "REGISTRY_CA_FILE", Role: Builder, Type: "file path", Shown: "system", Doc: "The internal registry's CA."},
	{Name: "HPKE_PRIVATE_KEY", Role: Builder, Type: "string", Secret: true, See: secrets, Doc: "For `hpke`: the private half. Never give it to the API."},
	{Name: "PROXY_URL", Role: Builder, Type: "URL", Doc: "The corporate proxy. Without it, only what is marked *direct* is reachable."},
	{Name: "PROXY_CA_FILE", Role: Builder, Type: "file path", Shown: "system", Doc: "The CA of a proxy that inspects TLS."},
	{Name: "DATA_DIR", Role: Builder, Type: "directory", Default: "/var/lib/oci-sync", Doc: "Cache, databases and work files."},
	{Name: "MAX_IMAGE_GB", Role: Builder, Type: "integer", Default: "20", Doc: "Larger images are refused."},
	{Name: "MAX_UNPACKED_GB", Role: Builder, Type: "integer", Default: "60", Doc: "Images larger than this unpacked are refused."},
	{Name: "SCAN_MEMORY_MB", Role: Builder, Type: "integer", Default: "4096", Doc: "Memory of one scan. Four run at once."},
	{Name: "SCAN_TIMEOUT", Role: Builder, Type: "duration", Default: "20m", Doc: "Time of one scan. At least `1m`."},
	{Name: "SCAN_NO_SANDBOX", Role: Builder, Type: "bool", Default: "false", Doc: "`true` runs scanners unconfined, on kernels without Landlock. Do not."},
	{Name: "SBOM_FORMATS", Role: Builder, Type: "list", Default: "cyclonedx", See: attest,
		Doc: "The SBOMs made and attached to each image: `cyclonedx`, or `cyclonedx,spdx`. CycloneDX is always made. A change applies to images analysed from then on."},
	{Name: "MAVEN_URLS", Role: Builder, Type: "list of URLs", Default: "https://repo1.maven.org/maven2", Shown: "Maven Central", Doc: "Maven mirrors, in order, separated by commas. HTTPS only."},
	{Name: "MAVEN_USER", Role: Builder, Type: "string", Doc: "For the mirrors."},
	{Name: "MAVEN_PASSWORD", Role: Builder, Type: "string", Secret: true, Doc: "For the mirrors."},
	{Name: "MAVEN_CA_FILE", Role: Builder, Type: "file path", Shown: "system", Doc: "The mirrors' CA."},
	{Name: "MAVEN_DIRECT", Role: Builder, Type: "bool", Default: "false", Doc: "`true` skips the proxy, for a mirror inside."},
	{Name: "FEED_PROJECT", Role: Builder, Type: "string", Default: "oci-sync-db", See: databases, Doc: "Where the vulnerability databases are kept in the internal registry."},
	{Name: "FEEDS_DIRECT", Role: Builder, Type: "bool", Default: "false", Doc: "`true` skips the proxy for databases."},
	{Name: "FEED_TRIVY_DB", Role: Builder, Type: "OCI reference", Shown: "`docker.io/aquasec/trivy-db:2`", Doc: "Trivy's vulnerability database."},
	{Name: "FEED_TRIVY_JAVA_DB", Role: Builder, Type: "OCI reference", Shown: "`docker.io/aquasec/trivy-java-db:1`", Doc: "Trivy's Java database."},
	{Name: "FEED_TRIVY_CHECKS", Role: Builder, Type: "OCI reference", Shown: "`docker.io/aquasec/trivy-checks:2`", Doc: "Trivy's misconfiguration checks, for charts."},
	{Name: "FEED_OSV", Role: Builder, Type: "URL", Shown: "`https://osv-vulnerabilities.storage.googleapis.com`", Doc: "OSV."},
	{Name: "FEED_NVD", Role: Builder, Type: "URL", Shown: "`https://nvd.nist.gov/feeds/json/cve/2.0`", Doc: "CVSS and CWE."},
	{Name: "FEED_KEV", Role: Builder, Type: "URL", Shown: "`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`", Doc: "Known exploited vulnerabilities."},
	{Name: "FEED_EPSS", Role: Builder, Type: "URL", Shown: "`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`", Doc: "EPSS."},
	{Name: "FEED_OSV_ECOSYSTEMS", Role: Builder, Type: "list", Shown: "21 ecosystems", Doc: "OSV ecosystems to fetch. An ecosystem that is left out makes images that need it incomplete."},
	{Name: "SIGNING_ENABLED", Role: Builder, Type: "bool", Default: "false", See: switches, Doc: "Switch of signing, and of every `OCISYNC_SIGN_` setting. Off: evaluation mode, unsigned."},
	{Name: "SIGN_VAULT_ADDR", Role: Builder, Type: "URL", Switch: "SIGNING_ENABLED", See: signing, Doc: "Vault or OpenBao, for transit keys. HTTPS."},
	{Name: "SIGN_VAULT_TOKEN_PATH", Role: Builder, Type: "file path", Switch: "SIGNING_ENABLED", Doc: "Its token, read again for every signature."},
	{Name: "SIGN_VAULT_CA_FILE", Role: Builder, Type: "file path", Shown: "system", Switch: "SIGNING_ENABLED", Doc: "Its CA."},
	{Name: "SIGN_KEY_DIR", Role: Builder, Type: "directory", Switch: "SIGNING_ENABLED", Doc: "A directory of PEM private keys, for testing only: source *Key file*, by file name."},
	{Name: "SIGN_AWS_KMS", Role: Builder, Type: "bool", Default: "false", Switch: "SIGNING_ENABLED", Doc: "`true`: AWS KMS keys, with the pod's workload identity."},
	{Name: "SIGN_AZURE", Role: Builder, Type: "bool", Default: "false", Switch: "SIGNING_ENABLED", Doc: "`true`: Azure Key Vault keys, with the pod's workload identity."},
	{Name: "SIGN_PKCS11_SOCKET", Role: Builder, Type: "file path", Switch: "SIGNING_ENABLED", See: hsm, Doc: "The PKCS#11 sidecar's socket."},
	{Name: "ATTESTATION_FORMATS", Role: Builder, Type: "list", Default: "notation", See: attest,
		Doc: "How admission attestations are signed: `notation`, `cosign` or `notation,cosign`. cosign needs an ECDSA P-256 key."},
	{Name: "ATTESTATION_DAYS", Role: Builder, Type: "integer", Default: "30", See: attest, Doc: "The longest an attestation is valid, 1 to 90. A revocation reaches clusters within this time."},
	{Name: "DEPENDENCY_TRACK_ENABLED", Role: Both, Type: "bool", Default: "false", Doc: "Reserved: Dependency-Track is on the roadmap, and `true` is refused."},
	{Name: "EMAIL_ENABLED", Role: Builder, Type: "bool", Default: "false", See: switches, Doc: "Switch of mail, and of every SMTP setting."},
	{Name: "SMTP_HOST", Role: Builder, Type: "host", Switch: "EMAIL_ENABLED", Doc: "Required with mail."},
	{Name: "SMTP_PORT", Role: Builder, Type: "integer", Default: "587", Switch: "EMAIL_ENABLED", Doc: "The SMTP port."},
	{Name: "SMTP_TLS", Role: Builder, Type: "`starttls` or `implicit`", Default: "starttls", Switch: "EMAIL_ENABLED", Doc: "TLS is never off."},
	{Name: "SMTP_FROM", Role: Builder, Type: "address", Switch: "EMAIL_ENABLED", Doc: "The sender. Required with mail."},
	{Name: "SMTP_USER", Role: Builder, Type: "string", Switch: "EMAIL_ENABLED", Doc: "To sign in to the SMTP server, if it needs it."},
	{Name: "SMTP_PASSWORD", Role: Builder, Type: "string", Switch: "EMAIL_ENABLED", Secret: true, Doc: "Its password."},
	{Name: "SMTP_CA_FILE", Role: Builder, Type: "file path", Shown: "system", Switch: "EMAIL_ENABLED", Doc: "The SMTP server's CA."},
	{Name: "WEBHOOKS_ENABLED", Role: Builder, Type: "bool", Default: "false", See: switches, Doc: "Switch of project webhooks."},
	{Name: "WEBHOOKS_DIRECT", Role: Builder, Type: "bool", Default: "false", Switch: "WEBHOOKS_ENABLED", Doc: "`true` skips the proxy for webhooks."},
	{Name: "WEBHOOKS_PRIVATE", Role: Builder, Type: "bool", Default: "false", Switch: "WEBHOOKS_ENABLED", Doc: "`true`, with `OCISYNC_WEBHOOKS_DIRECT`, allows private addresses."},
	{Name: "CLAMD_ADDRESS", Role: Builder, Type: "host:port", See: malware,
		Doc: "Where clamd listens, such as `clamav:3310`. With it, a platform admin can switch malware scanning on in Platform settings."},
	{Name: "MALWARE_CONCURRENCY", Role: Builder, Type: "integer", Default: "4", Doc: "Files sent to clamd at once, across every run: 1 to 64, and at most clamd's `MaxThreads`. Needs `OCISYNC_CLAMD_ADDRESS`."},

	// oci-sync migrate
	{Name: "APP_PASSWORD", Role: Migrate, Type: "string", Secret: true,
		Doc: "Only for `oci-sync migrate <role>`: it then creates the service role with this password, or sets it. Without it, you create the role."},

	// The PKCS#11 sidecar
	{Name: "P11_SOCKET", Role: Sidecar, Type: "file path", NoFile: true, See: hsm, Doc: "The socket it listens on, the builder's `OCISYNC_SIGN_PKCS11_SOCKET`. Required."},
	{Name: "P11_MODULE", Role: Sidecar, Type: "file path", NoFile: true, Doc: "The HSM's PKCS#11 library. Required."},
	{Name: "P11_PIN_FILE", Role: Sidecar, Type: "file path", NoFile: true, Doc: "The file that holds the key's PIN. Required."},
}

// defaults maps each variable to the default Load uses.
var defaults = func() map[string]string {
	m := make(map[string]string, len(Vars))
	for _, v := range Vars {
		m[v.Name] = v.Default
	}
	return m
}()
