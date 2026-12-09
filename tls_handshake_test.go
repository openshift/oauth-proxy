package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newTestCertificate returns a throwaway self-signed ECDSA certificate for 127.0.0.1.
func newTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	require.NoError(t, err)

	return cert
}

// startTLSHandshakeServer starts a TLS listener using cfg and serves connections until it is
// closed, so a client can complete a handshake against the configured server.
func startTLSHandshakeServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()

	cfg = cfg.Clone()
	cfg.Certificates = []tls.Certificate{newTestCertificate(t)}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tlsConn, ok := conn.(*tls.Conn); ok {
					if err := tlsConn.Handshake(); err != nil {
						return
					}
				}
				_, _ = fmt.Fprintln(conn, "ok")
			}(conn)
		}
	}()

	return ln.Addr().String()
}

// TestTLSProfileHandshake verifies end-to-end that the configured TLS profile (minimum version,
// cipher suites and groups) is applied to the server: the negotiated version, cipher suite and key
// exchange follow the flags, and mismatched clients cannot complete the handshake.
func TestTLSProfileHandshake(t *testing.T) {
	const (
		ecdsaAES128 = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		ecdsaAES256 = tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
	)

	tests := []struct {
		name string
		// server configuration (Options); empty means unset
		minVersion   string
		cipherSuites []string
		groups       []string
		// client constraints
		clientMinVersion   uint16
		clientMaxVersion   uint16
		clientCipherSuites []uint16
		clientCurves       []tls.CurveID
		// expectations; zero values are not asserted
		wantVersion uint16
		wantCipher  uint16
		wantCurve   tls.CurveID
		wantErr     bool
	}{
		{
			name:         "tls 1.3 default with x25519",
			groups:       []string{"X25519"},
			clientCurves: []tls.CurveID{tls.X25519},
			wantVersion:  tls.VersionTLS13,
			wantCurve:    tls.X25519,
		},
		{
			name:             "minimum version is enforced",
			minVersion:       "VersionTLS13",
			clientMaxVersion: tls.VersionTLS12,
			wantErr:          true,
		},
		{
			name:               "full tls 1.2 profile",
			minVersion:         "VersionTLS12",
			cipherSuites:       []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
			groups:             []string{"secp256r1"},
			clientMinVersion:   tls.VersionTLS12,
			clientMaxVersion:   tls.VersionTLS12,
			clientCipherSuites: []uint16{ecdsaAES128},
			clientCurves:       []tls.CurveID{tls.CurveP256},
			wantVersion:        tls.VersionTLS12,
			wantCipher:         ecdsaAES128,
			wantCurve:          tls.CurveP256,
		},
		{
			name:               "cipher suite outside the profile is rejected",
			minVersion:         "VersionTLS12",
			cipherSuites:       []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
			clientMinVersion:   tls.VersionTLS12,
			clientMaxVersion:   tls.VersionTLS12,
			clientCipherSuites: []uint16{ecdsaAES256},
			wantErr:            true,
		},
		{
			name:         "secp256r1 maps to CurveP256",
			groups:       []string{"secp256r1"},
			clientCurves: []tls.CurveID{tls.CurveP256},
			wantVersion:  tls.VersionTLS13,
			wantCurve:    tls.CurveP256,
		},
		{
			name:         "post-quantum hybrid",
			groups:       []string{"X25519MLKEM768"},
			clientCurves: []tls.CurveID{tls.X25519MLKEM768},
			wantVersion:  tls.VersionTLS13,
			wantCurve:    tls.X25519MLKEM768,
		},
		{
			name:         "no shared group fails the handshake",
			groups:       []string{"secp256r1"},
			clientCurves: []tls.CurveID{tls.X25519},
			wantErr:      true,
		},
		{
			name:         "unset groups keeps Go defaults",
			clientCurves: []tls.CurveID{tls.X25519},
			wantVersion:  tls.VersionTLS13,
			wantCurve:    tls.X25519,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := testOptions()
			opts.TLSMinVersion = tt.minVersion
			opts.TLSCipherSuites = tt.cipherSuites
			opts.TLSGroups = tt.groups
			require.NoError(t, opts.Validate(&testProvider{}))

			addr := startTLSHandshakeServer(t, (&Server{Opts: opts}).buildTLSConfig())

			dialer := &net.Dialer{Timeout: 5 * time.Second}
			conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
				InsecureSkipVerify: true, // self-signed test certificate
				MinVersion:         tt.clientMinVersion,
				MaxVersion:         tt.clientMaxVersion,
				CipherSuites:       tt.clientCipherSuites,
				CurvePreferences:   tt.clientCurves,
			})
			if tt.wantErr {
				require.Error(t, err, "handshake should fail for this TLS profile")
				return
			}
			require.NoError(t, err)
			defer conn.Close()

			state := conn.ConnectionState()
			if tt.wantVersion != 0 {
				require.Equal(t, tt.wantVersion, state.Version)
			}
			if tt.wantCipher != 0 {
				require.Equal(t, tt.wantCipher, state.CipherSuite)
			}
			if tt.wantCurve != 0 {
				require.Equal(t, tt.wantCurve, state.CurveID)
			}
		})
	}
}
