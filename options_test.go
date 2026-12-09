package main

import (
	"crypto"
	"crypto/tls"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bmizerany/assert"
	"github.com/openshift/oauth-proxy/providers"
)

type testProvider struct {
	providers.ProviderData
}

func testOptions() *Options {
	o := NewOptions()
	o.Upstreams = []string{"http://127.0.0.1:8080"}
	o.CookieSecret = "foobar"
	o.ClientID = "bazquux"
	o.ClientSecret = "xyzzyplugh"
	o.EmailDomains = []string{"*"}
	if err := o.Validate(&testProvider{}); err != nil {
		panic(err)
	}
	return o
}

func errorMsg(msgs []string) string {
	result := make([]string, 0)
	result = append(result, "Invalid configuration:")
	result = append(result, msgs...)
	return strings.Join(result, "\n  ")
}

func TestNewOptions(t *testing.T) {
	o := NewOptions()
	o.EmailDomains = []string{"*"}
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)

	expected := errorMsg([]string{
		"missing setting: upstream",
		"missing setting: cookie-secret",
		"missing setting: client-id",
		"missing setting: client-secret"})
	assert.Equal(t, expected, err.Error())
}

func TestInitializedOptions(t *testing.T) {
	o := testOptions()
	assert.Equal(t, nil, o.Validate(&testProvider{}))
}

// Note that it's not worth testing nonparseable URLs, since url.Parse()
// seems to parse damn near anything.
func TestRedirectURL(t *testing.T) {
	o := testOptions()
	o.RedirectURL = "https://myhost.com/oauth2/callback"
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	expected := &url.URL{
		Scheme: "https", Host: "myhost.com", Path: "/oauth2/callback"}
	assert.Equal(t, expected, o.redirectURL)
}

func TestProxyURLs(t *testing.T) {
	o := testOptions()
	t.Logf("%#v / %#v", o.Upstreams, o.proxyURLs)
	o.Upstreams = append(o.Upstreams, "http://127.0.0.1:8081")
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	t.Logf("%#v / %#v", o.Upstreams, o.proxyURLs)
	expected := []*url.URL{
		{Scheme: "http", Host: "127.0.0.1:8080", Path: "/"},
		// note the '/' was added
		{Scheme: "http", Host: "127.0.0.1:8081", Path: "/"},
	}
	assert.Equal(t, expected, o.proxyURLs)
}

func TestCompiledRegex(t *testing.T) {
	o := testOptions()
	regexps := []string{"/foo/.*", "/ba[rz]/quux"}
	o.SkipAuthRegex = regexps
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	actual := make([]string, 0)
	for _, regex := range o.CompiledSkipRegex {
		actual = append(actual, regex.String())
	}
	assert.Equal(t, regexps, actual)
}

func TestCompiledRegexError(t *testing.T) {
	o := testOptions()
	o.SkipAuthRegex = []string{"(foobaz", "barquux)"}
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)

	expected := errorMsg([]string{
		"error compiling regex=\"(foobaz\" error parsing regexp: " +
			"missing closing ): `(foobaz`",
		"error compiling regex=\"barquux)\" error parsing regexp: " +
			"unexpected ): `barquux)`"})
	assert.Equal(t, expected, err.Error())
}

func TestDefaultProviderApiSettings(t *testing.T) {
	o := testOptions()
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	p := o.provider.Data()
	assert.Equal(t, "", p.Scope)
}

func TestPassAccessTokenRequiresSpecificCookieSecretLengths(t *testing.T) {
	o := testOptions()
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	assert.Equal(t, false, o.PassAccessToken)
	o.PassAccessToken = true
	o.CookieSecret = "cookie of invalid length-"
	assert.NotEqual(t, nil, o.Validate(&testProvider{}))

	o.PassAccessToken = false
	o.CookieRefresh = time.Duration(24) * time.Hour
	assert.NotEqual(t, nil, o.Validate(&testProvider{}))

	o.CookieSecret = "16 bytes AES-128"
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	o.CookieSecret = "24 byte secret AES-192--"
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	o.CookieSecret = "32 byte secret for AES-256------"
	assert.Equal(t, nil, o.Validate(&testProvider{}))
}

func TestCookieRefreshMustBeLessThanCookieExpire(t *testing.T) {
	o := testOptions()
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	o.CookieSecret = "0123456789abcdefabcd"
	o.CookieRefresh = o.CookieExpire
	assert.NotEqual(t, nil, o.Validate(&testProvider{}))

	o.CookieRefresh -= time.Duration(1)
	assert.Equal(t, nil, o.Validate(&testProvider{}))
}

func TestBase64CookieSecret(t *testing.T) {
	o := testOptions()
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	// 32 byte, base64 (urlsafe) encoded key
	o.CookieSecret = "yHBw2lh2Cvo6aI_jn_qMTr-pRAjtq0nzVgDJNb36jgQ="
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	// 32 byte, base64 (urlsafe) encoded key, w/o padding
	o.CookieSecret = "yHBw2lh2Cvo6aI_jn_qMTr-pRAjtq0nzVgDJNb36jgQ"
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	// 24 byte, base64 (urlsafe) encoded key
	o.CookieSecret = "Kp33Gj-GQmYtz4zZUyUDdqQKx5_Hgkv3"
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	// 16 byte, base64 (urlsafe) encoded key
	o.CookieSecret = "LFEqZYvYUwKwzn0tEuTpLA=="
	assert.Equal(t, nil, o.Validate(&testProvider{}))

	// 16 byte, base64 (urlsafe) encoded key, w/o padding
	o.CookieSecret = "LFEqZYvYUwKwzn0tEuTpLA"
	assert.Equal(t, nil, o.Validate(&testProvider{}))
}

func TestValidateSignatureKey(t *testing.T) {
	o := testOptions()
	o.SignatureKey = "sha1:secret"
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, o.signatureData.hash, crypto.SHA1)
	assert.Equal(t, o.signatureData.key, "secret")
}

func TestValidateSignatureKeyInvalidSpec(t *testing.T) {
	o := testOptions()
	o.SignatureKey = "invalid spec"
	err := o.Validate(&testProvider{})
	assert.Equal(t, err.Error(), "Invalid configuration:\n"+
		"  invalid signature hash:key spec: "+o.SignatureKey)
}

func TestValidateSignatureKeyUnsupportedAlgorithm(t *testing.T) {
	o := testOptions()
	o.SignatureKey = "unsupported:default secret"
	err := o.Validate(&testProvider{})
	assert.Equal(t, err.Error(), "Invalid configuration:\n"+
		"  unsupported signature hash algorithm: "+o.SignatureKey)
}

func TestValidateCookie(t *testing.T) {
	o := testOptions()
	o.CookieName = "_valid_cookie_name"
	assert.Equal(t, nil, o.Validate(&testProvider{}))
}

func TestValidateCookieBadName(t *testing.T) {
	o := testOptions()
	o.CookieName = "_bad_cookie_name{}"
	err := o.Validate(&testProvider{})
	assert.Equal(t, err.Error(), "Invalid configuration:\n"+
		fmt.Sprintf("  invalid cookie name: %q", o.CookieName))
}

func TestValidateCookieSameSiteUnknown(t *testing.T) {
	o := testOptions()
	o.CookieSameSite = "foo"
	err := o.Validate(&testProvider{})
	assert.Equal(t, err.Error(), "Invalid configuration:\n"+
		fmt.Sprintf("  cookie_samesite (%q) must be one of ['', 'lax', 'strict', 'none']", o.CookieSameSite))
}

func TestValidateCookieSameSite(t *testing.T) {
	testCases := []string{"", "lax", "strict", "none"}
	for _, tc := range testCases {
		t.Run(tc, func(t *testing.T) {
			o := testOptions()
			o.CookieSameSite = tc
			assert.Equal(t, nil, o.Validate(&testProvider{}))
		})
	}
}

func TestValidateTLSMinVersionDefault(t *testing.T) {
	o := testOptions()
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, uint16(tls.VersionTLS13), o.tlsMinVersionValue)
}

func TestValidateTLSMinVersion(t *testing.T) {
	o := testOptions()
	o.TLSMinVersion = "VersionTLS12"
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, uint16(tls.VersionTLS12), o.tlsMinVersionValue)
}

func TestValidateTLSMinVersionInvalid(t *testing.T) {
	o := testOptions()
	o.TLSMinVersion = "VersionTLS99"
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)
	assert.Equal(t, true, strings.Contains(err.Error(), "unrecognized tls-min-version"))
}

func TestValidateTLSCipherSuites(t *testing.T) {
	o := testOptions()
	o.TLSCipherSuites = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 1, len(o.tlsCipherSuiteIDs))
	assert.Equal(t, uint16(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), o.tlsCipherSuiteIDs[0])
}

func TestValidateTLSCipherSuitesInvalid(t *testing.T) {
	o := testOptions()
	o.TLSCipherSuites = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "BOGUS_CIPHER"}
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)
	assert.Equal(t, true, strings.Contains(err.Error(), "BOGUS_CIPHER"))
}

func TestValidateTLSGroups(t *testing.T) {
	o := testOptions()
	o.TLSGroups = []string{"X25519", "secp256r1"}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 2, len(o.tlsCurveIDs))
	assert.Equal(t, tls.X25519, o.tlsCurveIDs[0])
	assert.Equal(t, tls.CurveP256, o.tlsCurveIDs[1])
}

func TestValidateTLSGroupsUnrecognizedSkipped(t *testing.T) {
	// Partially unrecognized groups are logged and skipped, not treated as a validation error, so
	// an operator passing a group name this build doesn't know degrades gracefully.
	o := testOptions()
	o.TLSGroups = []string{"X25519", "BOGUS_CURVE"}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 1, len(o.tlsCurveIDs))
	assert.Equal(t, tls.X25519, o.tlsCurveIDs[0])
}

func TestValidateTLSGroupsAllUnrecognized(t *testing.T) {
	// Fail closed: a non-empty groups list that resolves to nothing usable must be an error, not a
	// silent fall back to Go defaults (which would drop the intended restriction).
	o := testOptions()
	o.TLSGroups = []string{"BOGUS_CURVE", "ALSO_BOGUS"}
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)
	assert.Equal(t, true, strings.Contains(err.Error(), "no supported tls-groups"))
}

func TestValidateTLSGroupsExplicitlyEmptyFlag(t *testing.T) {
	// An explicitly passed empty --tls-groups (e.g. an unset variable expanded
	// in a deployment template) must be rejected: options.Resolve lets it
	// override a config-file value and silently fall back to Go's defaults.
	o := testOptions()
	o.TLSGroups = []string{""}
	o.explicitlySetFlags = map[string]bool{"tls-groups": true}
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)
	assert.Equal(t, true, strings.Contains(err.Error(), "--tls-groups was set but contains no group names"))
}

func TestValidateTLSCipherSuitesExplicitlyEmptyFlag(t *testing.T) {
	// Same precedence rule for the cipher suites flag.
	o := testOptions()
	o.TLSCipherSuites = []string{""}
	o.explicitlySetFlags = map[string]bool{"tls-cipher-suites": true}
	err := o.Validate(&testProvider{})
	assert.NotEqual(t, nil, err)
	assert.Equal(t, true, strings.Contains(err.Error(), "--tls-cipher-suites was set but contains no cipher suite names"))
}

func TestValidateTLSGroupsEmptyWithoutFlagIsUnset(t *testing.T) {
	// Without the explicit-flag marker the same empty list is just an unset
	// option: validation passes and no curve restriction is applied.
	o := testOptions()
	o.TLSGroups = []string{""}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 0, len(o.tlsCurveIDs))
}

func TestValidateTLSGroupsPostQuantum(t *testing.T) {
	// The library-go mapping covers the Go 1.26 post-quantum hybrids, so they must resolve rather
	// than be skipped as unrecognized.
	o := testOptions()
	o.TLSGroups = []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 3, len(o.tlsCurveIDs))
	assert.Equal(t, tls.X25519MLKEM768, o.tlsCurveIDs[0])
	assert.Equal(t, tls.SecP256r1MLKEM768, o.tlsCurveIDs[1])
	assert.Equal(t, tls.SecP384r1MLKEM1024, o.tlsCurveIDs[2])
}

func TestValidateTLSGroupsNormalized(t *testing.T) {
	// Comma-separated flag/config values may carry whitespace and empty entries.
	o := testOptions()
	o.TLSGroups = []string{" X25519 ", "", "secp256r1 "}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 2, len(o.tlsCurveIDs))
	assert.Equal(t, tls.X25519, o.tlsCurveIDs[0])
	assert.Equal(t, tls.CurveP256, o.tlsCurveIDs[1])
}

func TestValidateTLSGroupsEmptyIsUnset(t *testing.T) {
	// go-options coerces an unset --tls-groups string flag to [""]; that must behave like "not
	// configured" (Go defaults) rather than fail validation.
	o := testOptions()
	o.TLSGroups = []string{""}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 0, len(o.tlsCurveIDs))
}

func TestValidateTLSCipherSuitesNormalized(t *testing.T) {
	o := testOptions()
	o.TLSCipherSuites = []string{" TLS_AES_128_GCM_SHA256 ", ""}
	assert.Equal(t, nil, o.Validate(&testProvider{}))
	assert.Equal(t, 1, len(o.tlsCipherSuiteIDs))
}
