// Command pki-gen writes the THROWAWAY PKI that the WK-025 signature
// verification tests verify real certificates against.
//
// WHY A GENERATOR RATHER THAN COMMITTED FIXTURES: the decision function under
// test parses a DER certificate, walks it to a configured root and checks an
// ECDSA-SHA256 signature over a DSSE pre-authentication encoding. A hand-written
// fake of that (a base64 blob, a stubbed "verify" callback) would prove nothing
// about the code that has to survive a real bundle, and node cannot mint an
// X.509 certificate at all, so these have to come from a real CA implementation.
// The vendored node-forge build in this repository is RSA-only, hence Go's
// crypto/x509.
//
// THESE KEYS ARE PUBLIC AND MUST NEVER BE CONFIGURED AS A TRUST ROOT. They are
// committed on purpose, they are test fixtures, and the "untrusted root"
// scenario is only meaningful precisely because anybody can mint a certificate
// that chains to them. Regenerate with (file mode, because there is no Go
// module here - the only Go module in this repository is agent/supervisor):
//
//	cd backend/src/worker/fixtures/wk-025-sigstore
//	go run ./pki-gen/main.go .
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// The signer identity the fixtures carry, as a URI SAN. It is deliberately a
// FAKE owner on a realistic-looking shape: this repository does not verify what
// identity upstream aquasecurity/trivy actually signs with, the identity is an
// operator-supplied value, and a reader must not mistake this string for
// upstream's.
const signerURI = "https://github.com/wk025-fixture/trivy/.github/workflows/release.yml@refs/tags/v0.99.0"

func writePEM(path, typ string, der []byte) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		panic(err)
	}
}

func keyPair() (*ecdsa.PrivateKey, []byte) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		panic(err)
	}
	return k, der
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic(err)
	}
	return n
}

func makeRoot(dir, name, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, keyDER := keyPair()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"WK-025 TEST-ONLY THROWAWAY PKI - NOT A ROOT OF TRUST"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(30, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	writePEM(filepath.Join(dir, name+".crt.pem"), "CERTIFICATE", der)
	writePEM(filepath.Join(dir, name+".key.pem"), "EC PRIVATE KEY", keyDER)
	return cert, k
}

func makeLeaf(dir, name, cn, uri string, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) {
	k, keyDER := keyPair()
	u, err := url.Parse(uri)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(30, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		URIs:                  []*url.URL{u},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &k.PublicKey, issuerKey)
	if err != nil {
		panic(err)
	}
	writePEM(filepath.Join(dir, name+".crt.pem"), "CERTIFICATE", der)
	writePEM(filepath.Join(dir, name+".key.pem"), "EC PRIVATE KEY", keyDER)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: pki-gen <outdir>")
		os.Exit(2)
	}
	dir := os.Args[1]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	root, rootKey := makeRoot(dir, "wk025-test-root", "wk-025 test root (DO NOT TRUST)")
	makeLeaf(dir, "wk025-test-signer", "wk-025 test signer", signerURI, root, rootKey)
	rogue, rogueKey := makeRoot(dir, "wk025-rogue-root", "wk-025 rogue root (DO NOT TRUST)")
	// Same signing identity, different CA. This is the pair that proves the
	// chain check is load-bearing: an identity match alone would accept this.
	makeLeaf(dir, "wk025-rogue-signer", "wk-025 rogue signer", signerURI, rogue, rogueKey)
	fmt.Println("wrote", dir)
}
