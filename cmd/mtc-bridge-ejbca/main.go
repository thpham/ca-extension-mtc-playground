// Copyright (C) 2026 Thomas Pham — kimbo11ng
// SPDX-License-Identifier: Apache-2.0
//
// Command mtc-bridge-ejbca is an alternative entry point for the MTC Bridge
// that reads certificates from EJBCA CE via its REST API instead of
// DigiCert's MariaDB database. All other components (Merkle tree, tlog-tiles,
// assertions, ACME) are reused from upstream unchanged.

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/briantrzupek/ca-extension-merkle/internal/acme"
	"github.com/briantrzupek/ca-extension-merkle/internal/assertionissuer"
	"github.com/briantrzupek/ca-extension-merkle/internal/casource"
	"github.com/briantrzupek/ca-extension-merkle/internal/config"
	"github.com/briantrzupek/ca-extension-merkle/internal/cosigner"
	"github.com/briantrzupek/ca-extension-merkle/internal/ejbca"
	"github.com/briantrzupek/ca-extension-merkle/internal/issuancelog"
	"github.com/briantrzupek/ca-extension-merkle/internal/localca"
	"github.com/briantrzupek/ca-extension-merkle/internal/revocation"
	"github.com/briantrzupek/ca-extension-merkle/internal/store"
	"github.com/briantrzupek/ca-extension-merkle/internal/tlogtiles"
)

func main() {
	configFile := flag.String("config", "config-ejbca.yaml", "path to configuration file")
	generateKey := flag.String("generate-key", "", "generate a new Ed25519 key and exit")
	flag.Parse()

	if *generateKey != "" {
		pub, err := cosigner.GenerateKey(*generateKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Ed25519 key pair.\nPublic key (hex): %x\nPrivate key saved to: %s\n", pub, *generateKey)
		return
	}

	cfg, err := config.Load(*configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		os.Exit(1)
	}

	logLevel := config.ParseLogLevel(cfg.Logging.Level)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	logger.Info("mtc-bridge-ejbca starting",
		"version", "0.1.0",
		"config", *configFile,
	)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// ─── State store (PostgreSQL) — same as upstream ─────────────────────────
	stateStore, err := store.New(ctx, cfg.StateDB, logger.With("component", "store"))
	if err != nil {
		logger.Error("failed to connect to state store", "error", err)
		os.Exit(1)
	}
	defer stateStore.Close()

	if err := stateStore.Migrate(ctx); err != nil {
		logger.Error("migration failed", "error", err)
		os.Exit(1)
	}
	logger.Info("connected to state store")

	// ─── EJBCA adapter (replaces upstream's MariaDB cadb.Adapter) ────────────
	ejbcaCfg := ejbca.Config{
		BaseURL:            os.Getenv("EJBCA_BASE_URL"),
		ClientCertFile:     os.Getenv("EJBCA_CLIENT_CERT"),
		ClientCertPassword: os.Getenv("EJBCA_CLIENT_CERT_PASSWORD"),
		CAName:             os.Getenv("EJBCA_CA_NAME"),
		InsecureSkipVerify: os.Getenv("EJBCA_INSECURE_SKIP_VERIFY") == "true",
	}
	if ejbcaCfg.BaseURL == "" {
		logger.Error("EJBCA_BASE_URL environment variable is required")
		os.Exit(1)
	}

	caSource, err := ejbca.New(ctx, ejbcaCfg, logger.With("component", "ejbca"))
	if err != nil {
		logger.Error("failed to connect to EJBCA", "error", err)
		os.Exit(1)
	}
	defer caSource.Close()

	// ─── Cosigner — same as upstream ─────────────────────────────────────────
	cs, err := cosigner.New(cfg.Cosigner.KeyFile, cfg.Cosigner.KeyID, cfg.Log.Origin)
	if err != nil {
		logger.Error("failed to initialize cosigner", "error", err)
		os.Exit(1)
	}
	cs.SetCosignerID([]byte(cfg.Log.Origin))
	logger.Info("cosigner initialized",
		"key_id", cs.KeyID(),
		"origin", cs.Origin(),
		"public_key", cs.PublicKeyHex(),
	)

	// ─── Issuance log + revocation — same as upstream ────────────────────────
	ilog := issuancelog.New(stateStore, cs, cfg.Log.Origin, logger.With("component", "issuancelog"))
	revMgr := revocation.New(stateStore, logger.With("component", "revocation"))

	// ─── Watcher (our generic version accepting CASource interface) ──────────
	watcherCfg := casource.WatcherConfig{
		PollInterval:           cfg.Watcher.PollInterval,
		CheckpointInterval:     cfg.Watcher.CheckpointInterval,
		BatchSize:              cfg.Watcher.BatchSize,
		RevocationPollInterval: cfg.Watcher.RevocationPollInterval,
	}
	w := casource.NewWatcher(caSource, stateStore, ilog, revMgr, watcherCfg, logger.With("component", "watcher"))

	// ─── Assertion issuer — same as upstream ─────────────────────────────────
	issuerCfg := assertionissuer.Config{
		Enabled:            cfg.AssertionIssuer.IsEnabled(),
		BatchSize:          cfg.AssertionIssuer.BatchSize,
		Concurrency:        cfg.AssertionIssuer.Concurrency,
		StalenessThreshold: cfg.AssertionIssuer.StalenessThreshold,
	}
	for _, wh := range cfg.AssertionIssuer.Webhooks {
		issuerCfg.Webhooks = append(issuerCfg.Webhooks, assertionissuer.WebhookConfig{
			URL:     wh.URL,
			Pattern: wh.Pattern,
			Secret:  wh.Secret,
		})
	}
	issuer := assertionissuer.New(stateStore, cfg.Log.Origin, issuerCfg, logger.With("component", "assertionissuer"))
	w.OnCheckpoint(issuer.RunOnCheckpoint)

	// ─── CA name map for admin ───────────────────────────────────────────────
	caNameMap := make(map[string]string)
	for _, ca := range caSource.GetCAs() {
		caNameMap[ca.ID] = ca.Name
	}

	// ─── HTTP handlers ───────────────────────────────────────────────────────
	// Note: upstream admin.New() requires *watcher.Watcher (concrete type).
	// We skip the admin dashboard and serve tlog-tiles + a lightweight stats
	// endpoint instead. This avoids coupling to upstream's watcher type.
	tlogHandler := tlogtiles.New(stateStore, revMgr, cfg.Log.Origin, logger.With("component", "tlogtiles"))

	// ─── Optional ACME server — same as upstream ─────────────────────────────
	if cfg.ACME.Enabled {
		acmeCfg := acme.Config{
			ExternalURL:           cfg.ACME.ExternalURL,
			CAProxyURL:            cfg.ACME.CAURL,
			CAAPIKey:              cfg.ACME.CAAPIKey,
			CAID:                  cfg.ACME.CAID,
			TemplateID:            cfg.ACME.TemplateID,
			MTCBridgeURL:          cfg.ACME.MTCBridgeURL,
			OrderExpiry:           cfg.ACME.OrderExpiry,
			AssertionTimeout:      cfg.ACME.AssertionTimeout,
			AssertionPollInterval: cfg.ACME.AssertionPollInterval,
			AutoApproveChallenge:  cfg.ACME.AutoApproveChallenge,
			MTCMode:               cfg.LocalCA.MTCMode,
		}

		var lca *localca.LocalCA
		if cfg.LocalCA.Enabled {
			lca, err = localca.New(localca.Config{
				KeyFile:      cfg.LocalCA.KeyFile,
				CertFile:     cfg.LocalCA.CertFile,
				Validity:     cfg.LocalCA.Validity,
				Organization: cfg.LocalCA.Organization,
				Country:      cfg.LocalCA.Country,
			})
			if err != nil {
				logger.Error("failed to initialize local CA", "error", err)
				os.Exit(1)
			}
		}

		acmeSrv := acme.New(stateStore, acmeCfg, logger.With("component", "acme"), lca, ilog)
		acmeServer := &http.Server{
			Addr:         cfg.ACME.Addr,
			Handler:      acmeSrv,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 60 * time.Second,
			IdleTimeout:  120 * time.Second,
			BaseContext:  func(_ net.Listener) context.Context { return ctx },
		}
		go func() {
			logger.Info("ACME server starting", "addr", cfg.ACME.Addr)
			if cfg.ACME.TLSCert != "" && cfg.ACME.TLSKey != "" {
				if err := acmeServer.ListenAndServeTLS(cfg.ACME.TLSCert, cfg.ACME.TLSKey); err != http.ErrServerClosed {
					logger.Error("ACME server error", "error", err)
				}
			} else {
				if err := acmeServer.ListenAndServe(); err != http.ErrServerClosed {
					logger.Error("ACME server error", "error", err)
				}
			}
		}()
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			acmeServer.Shutdown(shutdownCtx)
		}()
	}

	// ─── Main HTTP server — same as upstream ─────────────────────────────────
	mux := http.NewServeMux()
	mux.Handle("/checkpoint", tlogHandler)
	mux.Handle("/tile/", tlogHandler)
	mux.Handle("/revocation", tlogHandler)
	mux.Handle("/proof/", tlogHandler)
	mux.Handle("/assertion/", tlogHandler)
	mux.Handle("/assertions/", tlogHandler)
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		certs, revocs := w.GetStats()
		fmt.Fprintf(rw, `{"status":"ok","source":"ejbca","ca":"%s","certs_processed":%d,"revocs_processed":%d,"timestamp":"%s"}`,
			ejbcaCfg.CAName, certs, revocs, time.Now().UTC().Format(time.RFC3339))
	})

	server := &http.Server{
		Addr:         cfg.HTTP.Addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
		BaseContext:  func(_ net.Listener) context.Context { return ctx },
	}

	go func() {
		if err := w.Run(ctx); err != nil && ctx.Err() == nil {
			logger.Error("watcher error", "error", err)
		}
	}()

	go func() {
		logger.Info("HTTP server starting", "addr", cfg.HTTP.Addr)
		if err := server.ListenAndServe(); err != http.ErrServerClosed {
			logger.Error("HTTP server error", "error", err)
		}
	}()

	<-ctx.Done()
	logger.Info("shutdown signal received")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("HTTP server shutdown error", "error", err)
	}

	logger.Info("mtc-bridge-ejbca stopped")
}
