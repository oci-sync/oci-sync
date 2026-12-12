// SPDX-License-Identifier: Apache-2.0

// Package config reads settings from the environment. Any variable NAME can
// instead be given as NAME_FILE, so secrets can stay in mounted files.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type LDAP struct {
	URL, CAFile, BindDN, BindPassword, BaseDN, UserFilter string
	UsernameAttr, DisplayNameAttr, EmailAttr              string
	Timeout                                               time.Duration
	// Groups are off without a base DN. GroupFilter finds a group by its
	// name, MemberFilter the groups whose member a user's DN is.
	GroupBaseDN, GroupFilter, MemberFilter, GroupNameAttr string
}

type Config struct {
	DatabaseURL string
	// Admin is the local account, created at the API's first start when no
	// local account exists. Without a password, one is generated and logged
	// once. With one, the account's password follows it.
	Admin                 Admin
	Listen, MetricsListen string
	TLSCert, TLSKey       string
	InsecureHTTP          bool
	TrustedProxies        []netip.Prefix
	RegistryHost          string
	LDAP                  *LDAP
	TagTTL                time.Duration
	ProxyURL              string
	ProxyCA               []byte
	Secrets               Secrets
	Scan                  Scan
	Sign                  Sign
	// Malware is set when malware scanning is on (US-06): the builder only.
	Malware *Malware
}

// Malware is how layers and charts are scanned with clamd. Its limits must agree
// with clamd's: MaxFile at most StreamMaxLength.
type Malware struct {
	Address      string // host:port of clamd
	MaxFile      int64  // bytes; larger files are skipped
	MaxLayer     int64  // uncompressed bytes; the rest of a larger layer is skipped
	LayerTimeout time.Duration
	Concurrency  int
	// RescanAfter is how old a layer's result may get before the next run
	// scans it again, with the database there is then. 0: at every new one.
	RescanAfter time.Duration
	// DBMaxAge is when the signature database counts as too old.
	DBMaxAge time.Duration
}

type Admin struct{ Username, Password string }

// Sign says whether the builder signs, and with which key services. Off, none
// is contacted and none may be configured; on, at least one is.
type Sign struct {
	Enabled                   bool
	VaultAddr, VaultTokenFile string
	// KeyDir holds PEM private keys, by file name: for testing only.
	KeyDir       string
	VaultCA      []byte
	AWS, Azure   bool
	PKCS11Socket string
	// Attestation formats (notation, cosign) and the most days one is valid.
	AttestNotation, AttestCosign bool
	AttestDays                   int64
}

// Scan is the builder's pipeline configuration.
type Scan struct {
	DataDir                              string
	CacheDir, WorkDir, FeedDir           string
	MaxMemory, MaxImage, MaxUnpacked     int64
	Timeout                              time.Duration
	NoSandbox                            bool
	SPDX                                 bool // an SPDX SBOM as well as the CycloneDX one
	MavenURLs                            []string
	MavenUser, MavenPassword             string
	MavenDirect                          bool
	MavenCA                              []byte
	RegistryAuth                         string // basic, ecr or gcp
	RegistryUser, RegistryPassword       string
	RegistryCA                           []byte
	FeedProject                          string
	FeedsDirect                          bool
	TrivyDB, JavaDB, OSV, NVD, KEV, EPSS string
	Checks                               string
	Ecosystems                           []string

	// Email and Webhooks switch notifications on. Off, nothing is sent there.
	Email, Webhooks                                     bool
	SMTPHost, SMTPUser, SMTPPassword, SMTPFrom, SMTPTLS string
	SMTPPort                                            int64
	SMTPCA                                              []byte
	WebhooksDirect, WebhooksPrivate                     bool
}

// Secrets selects how registry credentials are encrypted.
type Secrets struct {
	Provider                string // hpke, vault or awskms
	HPKEPublic, HPKEPrivate string

	VaultAddr, VaultCAFile, VaultMount, VaultKey, VaultTokenFile string

	KMSKeyID, KMSRegion string
}

func get(name, def string) (string, error) {
	if p := os.Getenv(name + "_FILE"); p != "" {
		if os.Getenv(name) != "" {
			return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return def, nil
}

// DatabaseURL is all that the migrate and breakglass commands need.
func DatabaseURL() (string, error) {
	v, err := get("OCISYNC_DATABASE_URL", "")
	if err == nil && v == "" {
		err = errors.New("OCISYNC_DATABASE_URL is required")
	}
	return v, err
}

// AppPassword is the password migrate gives the app role, if any.
func AppPassword() (string, error) { return get("OCISYNC_APP_PASSWORD", "") }

// Roles of the binary that Load configures.
const (
	API     = "api"
	Builder = "builder"
)

// Load reads one role's configuration and reports every problem at once.
func Load(role string) (*Config, error) {
	var errs []error
	g := func(name, def string) string {
		v, err := get("OCISYNC_"+name, def)
		if err != nil {
			errs = append(errs, err)
		}
		return v
	}
	// set reports whether a variable was given at all.
	set := func(name string) bool {
		return os.Getenv("OCISYNC_"+name) != "" || os.Getenv("OCISYNC_"+name+"_FILE") != ""
	}
	// on reads a switch: true or false, off by default.
	on := func(name string) bool {
		switch v := g(name, "false"); v {
		case "true":
			return true
		case "false":
			return false
		default:
			errs = append(errs, fmt.Errorf("OCISYNC_%s must be true or false, not %q", name, v))
			return false
		}
	}
	// given lists the variables of a switched-off service that were set anyway:
	// they would be ignored without a word.
	given := func(switchName string, names ...string) {
		var got []string
		for _, n := range names {
			if set(n) {
				got = append(got, "OCISYNC_"+n)
			}
		}
		if len(got) > 0 {
			errs = append(errs, fmt.Errorf("%s: set, but OCISYNC_%s is not true; switch it on, or remove them", strings.Join(got, ", "), switchName))
		}
	}
	// Reserved for services that are not available yet: they stay off.
	if on("OIDC_ENABLED") {
		errs = append(errs, errors.New("OCISYNC_OIDC_ENABLED: OIDC sign-in is not available yet (it is on the roadmap); set it to false"))
	}
	if on("DEPENDENCY_TRACK_ENABLED") {
		errs = append(errs, errors.New("OCISYNC_DEPENDENCY_TRACK_ENABLED: Dependency-Track is not available yet (it is on the roadmap); set it to false"))
	}
	c := &Config{
		Listen:        g("LISTEN", ":8443"),
		MetricsListen: g("METRICS_LISTEN", ":9090"),
		TLSCert:       g("TLS_CERT", ""),
		TLSKey:        g("TLS_KEY", ""),
		InsecureHTTP:  g("INSECURE_HTTP", "") == "true",
		RegistryHost:  g("REGISTRY_HOST", "registry.internal"),
	}
	var err error
	if c.DatabaseURL, err = DatabaseURL(); err != nil {
		errs = append(errs, err)
	}
	if role == API && (c.TLSCert == "" || c.TLSKey == "") && !c.InsecureHTTP {
		errs = append(errs, errors.New("OCISYNC_TLS_CERT and OCISYNC_TLS_KEY are required (or OCISYNC_INSECURE_HTTP=true for local development)"))
	}
	for _, s := range strings.FieldsFunc(g("TRUSTED_PROXIES", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("OCISYNC_TRUSTED_PROXIES: %w", err))
			continue
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}
	if c.TagTTL, err = time.ParseDuration(g("TAG_TTL", "1h")); err != nil || c.TagTTL < time.Minute {
		errs = append(errs, errors.New("OCISYNC_TAG_TTL must be a duration of at least 1m"))
	}
	c.Secrets = Secrets{Provider: g("SECRETS_PROVIDER", "hpke"), HPKEPublic: g("HPKE_PUBLIC_KEY", ""),
		VaultAddr: g("VAULT_ADDR", ""), VaultCAFile: g("VAULT_CA_FILE", ""), VaultMount: g("VAULT_MOUNT", "transit"),
		VaultKey: g("VAULT_KEY", "oci-sync"), VaultTokenFile: g("VAULT_TOKEN_PATH", ""),
		KMSKeyID: g("KMS_KEY_ID", ""), KMSRegion: g("KMS_REGION", "")}
	sec := &c.Secrets
	if role == Builder {
		sec.HPKEPrivate = g("HPKE_PRIVATE_KEY", "")
		c.ProxyURL = g("PROXY_URL", "")
		if f := g("PROXY_CA_FILE", ""); f != "" {
			if c.ProxyCA, err = os.ReadFile(f); err != nil {
				errs = append(errs, fmt.Errorf("OCISYNC_PROXY_CA_FILE: %w", err))
			}
		}
	} else if os.Getenv("OCISYNC_HPKE_PRIVATE_KEY") != "" || os.Getenv("OCISYNC_HPKE_PRIVATE_KEY_FILE") != "" {
		errs = append(errs, errors.New("the API must not be given OCISYNC_HPKE_PRIVATE_KEY: only the builder decrypts"))
	}
	if role == Builder {
		size := func(name, def string) int64 {
			n, err := strconv.ParseInt(g(name, def), 10, 64)
			if err != nil || n < 1 {
				errs = append(errs, fmt.Errorf("OCISYNC_%s must be a positive number", name))
			}
			return n
		}
		pem := func(name string) []byte {
			f := g(name, "")
			if f == "" {
				return nil
			}
			b, err := os.ReadFile(f)
			if err != nil {
				errs = append(errs, fmt.Errorf("OCISYNC_%s: %w", name, err))
			}
			return b
		}
		list := func(s string) []string {
			out := strings.Split(s, ",")
			for i := range out {
				out[i] = strings.TrimSpace(out[i])
			}
			return slices.DeleteFunc(out, func(s string) bool { return s == "" })
		}
		base := g("DATA_DIR", "/var/lib/oci-sync")
		c.Scan = Scan{DataDir: base, CacheDir: base + "/cache", WorkDir: base + "/work", FeedDir: base + "/feeds",
			MaxMemory: size("SCAN_MEMORY_MB", "4096") << 20, MaxImage: size("MAX_IMAGE_GB", "20") << 30, MaxUnpacked: size("MAX_UNPACKED_GB", "60") << 30,
			NoSandbox: g("SCAN_NO_SANDBOX", "") == "true",
			MavenURLs: list(g("MAVEN_URLS", "https://repo1.maven.org/maven2")), MavenUser: g("MAVEN_USER", ""), MavenPassword: g("MAVEN_PASSWORD", ""),
			MavenDirect: g("MAVEN_DIRECT", "") == "true", MavenCA: pem("MAVEN_CA_FILE"),
			RegistryAuth: g("REGISTRY_AUTH", "basic"), RegistryUser: g("REGISTRY_USER", ""), RegistryPassword: g("REGISTRY_PASSWORD", ""), RegistryCA: pem("REGISTRY_CA_FILE"),
			FeedProject: g("FEED_PROJECT", "oci-sync-db"), FeedsDirect: g("FEEDS_DIRECT", "") == "true",
			TrivyDB: g("FEED_TRIVY_DB", ""), JavaDB: g("FEED_TRIVY_JAVA_DB", ""), Checks: g("FEED_TRIVY_CHECKS", ""), OSV: g("FEED_OSV", ""), NVD: g("FEED_NVD", ""),
			KEV: g("FEED_KEV", ""), EPSS: g("FEED_EPSS", ""), Ecosystems: list(g("FEED_OSV_ECOSYSTEMS", ""))}
		smtp := []string{"SMTP_HOST", "SMTP_PORT", "SMTP_TLS", "SMTP_FROM", "SMTP_USER", "SMTP_PASSWORD", "SMTP_CA_FILE"}
		if c.Scan.Email = on("EMAIL_ENABLED"); c.Scan.Email {
			c.Scan.SMTPHost, c.Scan.SMTPUser, c.Scan.SMTPPassword = g("SMTP_HOST", ""), g("SMTP_USER", ""), g("SMTP_PASSWORD", "")
			c.Scan.SMTPFrom, c.Scan.SMTPTLS, c.Scan.SMTPPort, c.Scan.SMTPCA = g("SMTP_FROM", ""), g("SMTP_TLS", "starttls"), size("SMTP_PORT", "587"), pem("SMTP_CA_FILE")
			if c.Scan.SMTPHost == "" || c.Scan.SMTPFrom == "" || c.Scan.SMTPTLS != "starttls" && c.Scan.SMTPTLS != "implicit" {
				errs = append(errs, errors.New("OCISYNC_EMAIL_ENABLED=true needs OCISYNC_SMTP_HOST and OCISYNC_SMTP_FROM, and OCISYNC_SMTP_TLS is starttls or implicit"))
			}
		} else {
			given("EMAIL_ENABLED", smtp...)
		}
		malware := []string{"CLAMD_ADDRESS", "MALWARE_MAX_FILE_MB", "MALWARE_MAX_LAYER_GB", "MALWARE_LAYER_TIMEOUT", "MALWARE_CONCURRENCY", "MALWARE_RESCAN_AFTER", "MALWARE_DB_MAX_AGE"}
		if on("MALWARE_ENABLED") {
			m := &Malware{Address: g("CLAMD_ADDRESS", ""), MaxFile: size("MALWARE_MAX_FILE_MB", "100") << 20, MaxLayer: size("MALWARE_MAX_LAYER_GB", "10") << 30,
				Concurrency: int(size("MALWARE_CONCURRENCY", "4"))}
			if host, port, err := net.SplitHostPort(m.Address); err != nil || host == "" || port == "" {
				errs = append(errs, errors.New("OCISYNC_MALWARE_ENABLED=true needs OCISYNC_CLAMD_ADDRESS, the host:port of clamd, such as clamav:3310"))
			}
			if m.MaxFile < 1<<20 || m.MaxFile > 4<<30 {
				errs = append(errs, errors.New("OCISYNC_MALWARE_MAX_FILE_MB must be from 1 to 4096, and at most clamd's StreamMaxLength"))
			}
			if m.MaxLayer < 1<<30 {
				errs = append(errs, errors.New("OCISYNC_MALWARE_MAX_LAYER_GB must be at least 1"))
			}
			if m.Concurrency < 1 || m.Concurrency > 64 {
				errs = append(errs, errors.New("OCISYNC_MALWARE_CONCURRENCY must be from 1 to 64, and at most clamd's MaxThreads"))
			}
			dur := func(name, v string, least, top time.Duration) time.Duration {
				d, err := time.ParseDuration(v)
				if err != nil || d < least || d > top {
					errs = append(errs, fmt.Errorf("OCISYNC_%s must be a duration from %s to %s", name, least, top))
				}
				return d
			}
			m.LayerTimeout = dur("MALWARE_LAYER_TIMEOUT", g("MALWARE_LAYER_TIMEOUT", "15m"), time.Minute, 6*time.Hour)
			m.RescanAfter = dur("MALWARE_RESCAN_AFTER", g("MALWARE_RESCAN_AFTER", "24h"), 0, 30*24*time.Hour)
			m.DBMaxAge = dur("MALWARE_DB_MAX_AGE", g("MALWARE_DB_MAX_AGE", "72h"), time.Hour, 365*24*time.Hour)
			c.Malware = m
		} else {
			given("MALWARE_ENABLED", malware...)
		}
		if c.Scan.Webhooks = on("WEBHOOKS_ENABLED"); c.Scan.Webhooks {
			c.Scan.WebhooksDirect, c.Scan.WebhooksPrivate = on("WEBHOOKS_DIRECT"), on("WEBHOOKS_PRIVATE")
		} else {
			given("WEBHOOKS_ENABLED", "WEBHOOKS_DIRECT", "WEBHOOKS_PRIVATE")
		}
		keys := []string{"SIGN_VAULT_ADDR", "SIGN_VAULT_TOKEN_PATH", "SIGN_VAULT_CA_FILE", "SIGN_KEY_DIR", "SIGN_AWS_KMS", "SIGN_AZURE", "SIGN_PKCS11_SOCKET"}
		if c.Sign.Enabled = on("SIGNING_ENABLED"); c.Sign.Enabled {
			c.Sign.VaultAddr, c.Sign.VaultTokenFile, c.Sign.VaultCA = g("SIGN_VAULT_ADDR", ""), g("SIGN_VAULT_TOKEN_PATH", ""), pem("SIGN_VAULT_CA_FILE")
			c.Sign.KeyDir, c.Sign.AWS, c.Sign.Azure, c.Sign.PKCS11Socket = g("SIGN_KEY_DIR", ""), on("SIGN_AWS_KMS"), on("SIGN_AZURE"), g("SIGN_PKCS11_SOCKET", "")
			if (c.Sign.VaultAddr == "") != (c.Sign.VaultTokenFile == "") || c.Sign.VaultAddr != "" && !strings.HasPrefix(c.Sign.VaultAddr, "https://") {
				errs = append(errs, errors.New("OCISYNC_SIGN_VAULT_ADDR must be https, and needs OCISYNC_SIGN_VAULT_TOKEN_PATH"))
			}
			if c.Sign.KeyDir != "" {
				if fi, err := os.Stat(c.Sign.KeyDir); err != nil || !fi.IsDir() {
					errs = append(errs, errors.New("OCISYNC_SIGN_KEY_DIR must be a directory the builder can read"))
				}
			}
			if c.Sign.VaultAddr == "" && c.Sign.KeyDir == "" && !c.Sign.AWS && !c.Sign.Azure && c.Sign.PKCS11Socket == "" {
				errs = append(errs, errors.New("OCISYNC_SIGNING_ENABLED=true needs a key service: OCISYNC_SIGN_VAULT_ADDR (OpenBao or Vault transit), "+
					"OCISYNC_SIGN_KEY_DIR (key files, for testing), OCISYNC_SIGN_AWS_KMS, OCISYNC_SIGN_AZURE or OCISYNC_SIGN_PKCS11_SOCKET"))
			}
		} else {
			given("SIGNING_ENABLED", keys...)
		}
		for _, f := range list(g("ATTESTATION_FORMATS", "notation")) {
			switch f {
			case "notation":
				c.Sign.AttestNotation = true
			case "cosign":
				c.Sign.AttestCosign = true
			default:
				errs = append(errs, errors.New("OCISYNC_ATTESTATION_FORMATS lists notation, cosign or both"))
			}
		}
		if !c.Sign.AttestNotation && !c.Sign.AttestCosign {
			errs = append(errs, errors.New("OCISYNC_ATTESTATION_FORMATS needs notation, cosign or both: every admission is attested"))
		}
		// Kyverno verifies at most 50 attestations of an image, and each renewal adds one.
		if c.Sign.AttestDays = size("ATTESTATION_DAYS", "30"); c.Sign.AttestDays < 1 || c.Sign.AttestDays > 90 {
			errs = append(errs, errors.New("OCISYNC_ATTESTATION_DAYS must be from 1 to 90"))
		}
		// CycloneDX is what Dependency-Track and the VEX export use: it is always made.
		sbom := list(g("SBOM_FORMATS", "cyclonedx"))
		for _, f := range sbom {
			if f == "spdx" {
				c.Scan.SPDX = true
			} else if f != "cyclonedx" {
				errs = append(errs, errors.New("OCISYNC_SBOM_FORMATS lists cyclonedx, and spdx if wanted"))
			}
		}
		if !slices.Contains(sbom, "cyclonedx") {
			errs = append(errs, errors.New("OCISYNC_SBOM_FORMATS needs cyclonedx: it is always made"))
		}
		if c.Scan.Timeout, err = time.ParseDuration(g("SCAN_TIMEOUT", "20m")); err != nil || c.Scan.Timeout < time.Minute {
			errs = append(errs, errors.New("OCISYNC_SCAN_TIMEOUT must be a duration of at least 1m"))
		}
		if len(c.Scan.MavenURLs) == 0 {
			errs = append(errs, errors.New("OCISYNC_MAVEN_URLS is required: Maven dependencies must be resolved"))
		}
		for _, u := range c.Scan.MavenURLs {
			if !strings.HasPrefix(u, "https://") {
				errs = append(errs, errors.New("OCISYNC_MAVEN_URLS must be https"))
			}
		}
		switch {
		case c.Scan.RegistryAuth == "basic" && (c.Scan.RegistryUser == "" || c.Scan.RegistryPassword == ""):
			errs = append(errs, errors.New("OCISYNC_REGISTRY_USER and _REGISTRY_PASSWORD are required"))
		case c.Scan.RegistryAuth != "basic" && c.Scan.RegistryAuth != "ecr" && c.Scan.RegistryAuth != "gcp":
			errs = append(errs, errors.New("OCISYNC_REGISTRY_AUTH must be basic, ecr or gcp"))
		case c.Scan.RegistryAuth != "basic" && (c.Scan.RegistryUser != "" || c.Scan.RegistryPassword != ""):
			errs = append(errs, errors.New("OCISYNC_REGISTRY_USER and _REGISTRY_PASSWORD are only for OCISYNC_REGISTRY_AUTH=basic"))
		}
	}
	switch {
	case sec.Provider == "hpke" && role == API && sec.HPKEPublic == "":
		errs = append(errs, errors.New("OCISYNC_HPKE_PUBLIC_KEY is required (create a pair with `oci-sync keygen`)"))
	case sec.Provider == "hpke" && role == Builder && sec.HPKEPrivate == "":
		errs = append(errs, errors.New("OCISYNC_HPKE_PRIVATE_KEY is required"))
	case sec.Provider == "vault" && (sec.VaultAddr == "" || sec.VaultTokenFile == ""):
		errs = append(errs, errors.New("OCISYNC_VAULT_ADDR and OCISYNC_VAULT_TOKEN_PATH are required"))
	case sec.Provider == "awskms" && (sec.KMSKeyID == "" || sec.KMSRegion == ""):
		errs = append(errs, errors.New("OCISYNC_KMS_KEY_ID and OCISYNC_KMS_REGION are required"))
	case sec.Provider != "hpke" && sec.Provider != "vault" && sec.Provider != "awskms":
		errs = append(errs, fmt.Errorf("unknown OCISYNC_SECRETS_PROVIDER %q", sec.Provider))
	}
	ldap := []string{"LDAP_URL", "LDAP_CA_FILE", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD", "LDAP_BASE_DN", "LDAP_USER_FILTER", "LDAP_USERNAME_ATTR",
		"LDAP_DISPLAY_NAME_ATTR", "LDAP_EMAIL_ATTR", "LDAP_GROUP_BASE_DN", "LDAP_GROUP_FILTER", "LDAP_MEMBER_FILTER", "LDAP_GROUP_NAME_ATTR"}
	if role == API {
		c.Admin = Admin{Username: strings.ToLower(strings.TrimSpace(g("ADMIN_USERNAME", "admin"))), Password: g("ADMIN_PASSWORD", "")}
		if c.Admin.Username == "" || strings.ContainsAny(c.Admin.Username, " \t:") || len(c.Admin.Username) > 64 {
			errs = append(errs, errors.New("OCISYNC_ADMIN_USERNAME is not a usable name"))
		}
		if c.Admin.Password != "" && len(c.Admin.Password) < 16 {
			errs = append(errs, errors.New("OCISYNC_ADMIN_PASSWORD needs at least 16 characters"))
		}
	}
	if role == API && !on("LDAP_ENABLED") {
		given("LDAP_ENABLED", ldap...)
	} else if role == API {
		url := g("LDAP_URL", "")
		if url == "" {
			errs = append(errs, errors.New("OCISYNC_LDAP_ENABLED=true needs OCISYNC_LDAP_URL"))
		}
		l := &LDAP{
			URL: url, CAFile: g("LDAP_CA_FILE", ""), BindDN: g("LDAP_BIND_DN", ""),
			BindPassword: g("LDAP_BIND_PASSWORD", ""), BaseDN: g("LDAP_BASE_DN", ""),
			UserFilter:      g("LDAP_USER_FILTER", "(&(objectClass=person)(uid=%s))"),
			UsernameAttr:    g("LDAP_USERNAME_ATTR", "uid"),
			DisplayNameAttr: g("LDAP_DISPLAY_NAME_ATTR", "cn"),
			EmailAttr:       g("LDAP_EMAIL_ATTR", "mail"),
			Timeout:         5 * time.Second,
			GroupBaseDN:     g("LDAP_GROUP_BASE_DN", ""),
			GroupFilter:     g("LDAP_GROUP_FILTER", "(&(objectClass=groupOfNames)(cn=%s))"),
			MemberFilter:    g("LDAP_MEMBER_FILTER", "(&(objectClass=groupOfNames)(member=%s))"),
			GroupNameAttr:   g("LDAP_GROUP_NAME_ATTR", "cn"),
		}
		if l.BindDN == "" || l.BindPassword == "" || l.BaseDN == "" {
			errs = append(errs, errors.New("OCISYNC_LDAP_BIND_DN, _BIND_PASSWORD and _BASE_DN are required with OCISYNC_LDAP_URL"))
		}
		if strings.Count(l.UserFilter, "%s") != 1 {
			errs = append(errs, errors.New("OCISYNC_LDAP_USER_FILTER must contain %s exactly once"))
		}
		for _, f := range [][2]string{{"GROUP_FILTER", l.GroupFilter}, {"MEMBER_FILTER", l.MemberFilter}} {
			if l.GroupBaseDN != "" && strings.Count(f[1], "%s") != 1 {
				errs = append(errs, fmt.Errorf("OCISYNC_LDAP_%s must contain %%s exactly once", f[0]))
			}
		}
		c.LDAP = l
	}
	return c, errors.Join(errs...)
}
