/*
Copyright 2020 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package tls

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/testr"
	"golang.org/x/sync/errgroup"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
)

func TestFileSource_ReadsFile(t *testing.T) {
	dir := t.TempDir()

	serial := "serial1"
	pkBytes, certBytes := generatePrivateKeyAndCertificate(t, serial)
	pkFile := writeTempFile(t, dir, "pk", pkBytes)
	certFile := writeTempFile(t, dir, "cert", certBytes)

	interval := time.Millisecond * 500
	source := FileCertificateSource{
		CertPath:       certFile,
		KeyPath:        pkFile,
		UpdateInterval: interval,
		log:            testr.New(t),
	}
	ctx, cancel := context.WithCancel(logr.NewContext(t.Context(), testr.New(t)))
	errGroup := new(errgroup.Group)
	errGroup.Go(func() error {
		return source.Start(ctx)
	})

	time.Sleep(interval * 2)
	cert, err := source.GetCertificate(nil)
	if err != nil {
		cancel()
		t.Fatalf("got an unexpected error: %v", err)
	}
	x509Crt, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		cancel()
		t.Fatalf("failed to decode x509 certificate: %v", err)
	}
	if x509Crt.Subject.SerialNumber != serial {
		cancel()
		t.Errorf("certificate had unexpected serial number. exp=%s, got=%s", serial, x509Crt.Subject.SerialNumber)
	}
	cancel()
	if err := errGroup.Wait(); err != nil {
		t.Errorf("FileCertificateSource failed %v", err)
	}
}

func TestFileSource_UpdatesFile(t *testing.T) {
	dir := t.TempDir()

	serial := "serial1"
	pkBytes, certBytes := generatePrivateKeyAndCertificate(t, serial)
	pkFile := writeTempFile(t, dir, "pk", pkBytes)
	certFile := writeTempFile(t, dir, "cert", certBytes)

	interval := time.Millisecond * 500
	source := FileCertificateSource{
		CertPath:       certFile,
		KeyPath:        pkFile,
		UpdateInterval: interval,
	}
	ctx, cancel := context.WithCancel(logr.NewContext(t.Context(), testr.New(t)))
	errGroup := new(errgroup.Group)
	errGroup.Go(func() error {
		return source.Start(ctx)
	})

	time.Sleep(interval * 2)
	cert, err := source.GetCertificate(nil)
	if err != nil {
		cancel()
		t.Fatalf("got an unexpected error: %v", err)
	}
	x509Crt, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		cancel()
		t.Fatalf("failed to decode x509 certificate: %v", err)
	}
	if x509Crt.Subject.SerialNumber != serial {
		cancel()
		t.Errorf("certificate had unexpected serial number. exp=%s, got=%s", serial, x509Crt.Subject.SerialNumber)
	}

	// Update the certificate data in-place
	serial = "serial2"
	pkBytes, certBytes = generatePrivateKeyAndCertificate(t, serial)
	writeTempFile(t, dir, "pk", pkBytes)
	writeTempFile(t, dir, "cert", certBytes)

	time.Sleep(interval * 2)
	cert, err = source.GetCertificate(nil)
	if err != nil {
		cancel()
		t.Fatalf("got an unexpected error: %v", err)
	}
	x509Crt, err = x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		cancel()
		t.Fatalf("failed to decode x509 certificate: %v", err)
	}
	if x509Crt.Subject.SerialNumber != serial {
		cancel()
		t.Errorf("certificate had unexpected serial number. exp=%s, got=%s", serial, x509Crt.Subject.SerialNumber)
	}

	cancel()
	if err := errGroup.Wait(); err != nil {
		t.Errorf("FileCertificateSource failed: %v", err)
	}
}

func TestFileSource_ResetsFailuresAfterSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()

		pkBytes, certBytes := generatePrivateKeyAndCertificate(t, "serial1")
		pkFile := writeTempFile(t, dir, "pk", pkBytes)
		certFile := writeTempFile(t, dir, "cert", certBytes)

		interval := time.Second
		source := FileCertificateSource{
			CertPath:       certFile,
			KeyPath:        pkFile,
			UpdateInterval: interval,
			MaxFailures:    2,
		}
		ctx, cancel := context.WithCancel(logr.NewContext(t.Context(), testr.New(t)))
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- source.Start(ctx)
		}()

		// Step between ticks so each tick sees the file state set before it.
		time.Sleep(interval / 2)

		hideKey := func() {
			if err := os.Rename(pkFile, pkFile+".hidden"); err != nil {
				t.Fatal(err)
			}
		}
		restoreKey := func() {
			if err := os.Rename(pkFile+".hidden", pkFile); err != nil {
				t.Fatal(err)
			}
		}

		// Two failed reads with a good read between them are not
		// consecutive, so they must not reach MaxFailures.
		hideKey()
		time.Sleep(interval)
		restoreKey()
		time.Sleep(interval)
		hideKey()
		time.Sleep(interval)
		restoreKey()

		select {
		case err := <-errCh:
			t.Fatalf("FileCertificateSource stopped after non-consecutive failures: %v", err)
		default:
		}

		// Two consecutive failed reads reach MaxFailures and stop the source.
		hideKey()
		time.Sleep(2 * interval)

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("FileCertificateSource stopped without an error after consecutive failures")
			}
		default:
			t.Fatal("FileCertificateSource did not stop after consecutive failures reached MaxFailures")
		}
	})
}

func TestFileSource_CountsFailedInitialRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()

		interval := time.Second
		source := FileCertificateSource{
			CertPath:       filepath.Join(dir, "cert"),
			KeyPath:        filepath.Join(dir, "pk"),
			UpdateInterval: interval,
			MaxFailures:    2,
		}
		ctx, cancel := context.WithCancel(logr.NewContext(t.Context(), testr.New(t)))
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- source.Start(ctx)
		}()

		// The failed initial read and the failed read on the first tick are
		// two consecutive failures.
		time.Sleep(interval + interval/2)

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("FileCertificateSource stopped without an error after consecutive failures")
			}
		default:
			t.Fatal("FileCertificateSource did not count the failed initial read")
		}
	})
}

func generatePrivateKeyAndCertificate(t *testing.T, serial string) ([]byte, []byte) {
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	pkBytes, err := pki.EncodePrivateKey(pk, cmapi.PKCS8)
	if err != nil {
		t.Fatal(err)
	}

	cert := &x509.Certificate{
		BasicConstraintsValid: true,
		PublicKeyAlgorithm:    x509.RSA,
		Subject: pkix.Name{
			SerialNumber: serial,
			CommonName:   "example.com",
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Minute * 10),
		// see http://golang.org/pkg/crypto/x509/#KeyUsage
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, cert, err = pki.SignCertificate(cert, cert, pk.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	certBytes, err := pki.EncodeX509(cert)
	if err != nil {
		t.Fatal(err)
	}

	return pkBytes, certBytes
}

func writeTempFile(t *testing.T, dir, name string, data []byte) string {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}

	return f.Name()
}
