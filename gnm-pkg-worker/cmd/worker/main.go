package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/skoczo/LanAlmanac/gnm-pkg-worker/internal/httpapi"
)

// workerVersion can be overridden at build time via:
// -ldflags="-X main.workerVersion=..."
var workerVersion = "0.1.0-dev"

func main() {
	addr := os.Getenv("GNM_PKG_WORKER_ADDR")
	if addr == "" {
		addr = ":8081"
	}

	insecureHTTP := strings.EqualFold(strings.TrimSpace(os.Getenv("GNM_PKG_WORKER_INSECURE_HTTP")), "true")
	var tlsCfg *tls.Config
	var certFP string
	if !insecureHTTP {
		var tlsErr error
		tlsCfg, certFP, tlsErr = httpapi.LoadOrGenerateTLSConfig(
			strings.TrimSpace(os.Getenv("GNM_PKG_WORKER_TLS_CERT")),
			strings.TrimSpace(os.Getenv("GNM_PKG_WORKER_TLS_KEY")),
		)
		if tlsErr != nil {
			log.Fatalf("Failed to initialize worker TLS 1.3 configuration: %v", tlsErr)
		}
		log.Printf("gnm-pkg-worker TLS 1.3 enabled (leaf sha256=%s)", certFP)
	} else {
		log.Printf("WARNING: gnm-pkg-worker running in plain HTTP mode (GNM_PKG_WORKER_INSECURE_HTTP=true)")
	}

	secretBytes := []byte(os.Getenv("GNM_PKG_WORKER_AUTH_SECRET"))
	defer clear(secretBytes)

	handler, err := httpapi.NewHandler(httpapi.Config{
		AuthSecret:       secretBytes,
		WorkerVersion:    workerVersion,
		TLSCertSHA256Hex: certFP,
	})
	clear(secretBytes)
	if err != nil {
		log.Fatalf("Failed to initialize worker HTTP handler: %v", err)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("gnm-pkg-worker (%s, contract %s) listening on %s", workerVersion, httpapi.ContractVersion, addr)
		var listenErr error
		if tlsCfg != nil {
			listenErr = srv.ListenAndServeTLS("", "")
		} else {
			listenErr = srv.ListenAndServe()
		}
		if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
			errCh <- listenErr
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("Worker HTTP server error: %v", err)
		}
	case sig := <-sigCh:
		log.Printf("Received signal %s, shutting down gracefully...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("Graceful shutdown error: %v", err)
		}
	}
}
