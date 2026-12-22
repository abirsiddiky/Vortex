package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCertPair(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "vortex.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCertReloaderHotReloadAndCorruptFallback(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	writeTestCertPair(t, certPath, keyPath, 100)

	reloader, err := NewCertReloader(certPath, keyPath, nil)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	defer reloader.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := reloader.Watch(ctx); err != nil {
		t.Fatalf("Watch: %v", err)
	}

	readSerial := func() int64 {
		c, err := reloader.GetCertificate(nil)
		if err != nil || len(c.Certificate) == 0 {
			t.Fatalf("GetCertificate: %v", err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		return leaf.SerialNumber.Int64()
	}

	if s := readSerial(); s != 100 {
		t.Fatalf("expected initial serial 100, got %d", s)
	}

	// Rotate certificate on disk -> fsnotify debounced hot reload must pick up serial 200.
	writeTestCertPair(t, certPath, keyPath, 200)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if readSerial() == 200 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if s := readSerial(); s != 200 {
		t.Fatalf("expected hot-reloaded serial 200, got %d (reloads=%d)", s, reloader.ReloadCount())
	}

	// Write corrupt certificate -> must keep serving last valid serial 200!
	if err := os.WriteFile(certPath, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if s := readSerial(); s != 200 {
		t.Fatalf("expected reloader to preserve last valid cert 200 after corrupt write, got %d", s)
	}
}
