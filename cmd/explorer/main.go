// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Command explorer is the whole of Explorer: `explorer serve` runs the web
// service, and every other verb is the operator CLI installed at
// /usr/local/bin/explorer (doctor, update, access, env, tls, ...).
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ElcanoTek/explorer/internal/config"
	"github.com/ElcanoTek/explorer/internal/ops"
	"github.com/ElcanoTek/explorer/internal/version"
	"github.com/ElcanoTek/explorer/internal/web"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	if len(argv) == 0 {
		fmt.Print(ops.Usage)
		return 0
	}
	switch argv[0] {
	case "serve":
		if len(argv) > 1 {
			switch {
			case argv[1] == "-h" || argv[1] == "--help":
				fmt.Println("usage: explorer serve [--check-config]\n" +
					"  Configuration comes from the environment and .env files.\n" +
					"  --check-config   validate it as a start would, print the verdict, and exit")
				return 0
			case argv[1] == "--check-config" && len(argv) == 2:
				return checkConfig(os.Stdout, os.Stderr)
			}
			fmt.Fprintf(os.Stderr, "explorer serve takes no arguments but --check-config (got %q)\n", argv[1:])
			return 2
		}
		return serve()
	case "version", "--version", "-v":
		fmt.Println("explorer " + version.Revision())
		return 0
	case "access":
		return accessCommand(argv[1:])
	case "token":
		return tokenCommand(argv[1:])
	default:
		return ops.Run(argv)
	}
}

// loadSettings reads and validates the configuration `explorer serve` runs
// with. Any error means the service must not start; none of its text
// carries a configured value (config.ValidationErrors).
func loadSettings(appDir string) (config.Settings, map[string]string, error) {
	settings, env, err := config.Load(appDir)
	if err != nil {
		return settings, env, err
	}
	return settings, env, settings.Validate()
}

// checkConfig is `explorer serve --check-config`: the verdict a start would
// reach, one problem per line, without opening a socket or touching S3.
func checkConfig(stdout, stderr io.Writer) int {
	settings, _, err := loadSettings(config.AppDir())
	if err != nil {
		fmt.Fprintln(stderr, "explorer: configuration refused; the service would not start:")
		var problems config.ValidationErrors
		if errors.As(err, &problems) {
			for _, p := range problems {
				fmt.Fprintln(stderr, "  - "+p)
			}
		} else {
			fmt.Fprintln(stderr, "  - "+err.Error())
		}
		return config.ExitConfig
	}
	mode := "deployment checks passed"
	if settings.DevMode {
		mode = "DEVELOPMENT MODE (EXPLORER_DEV_MODE): deployment checks skipped"
	}
	fmt.Fprintf(stdout, "configuration ok (auth mode %s; %s)\n", settings.AuthMode, mode)
	return 0
}

func serve() int {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	settings, env, err := loadSettings(config.AppDir())
	if err != nil {
		// Fail closed: a deployment that has not said which bucket, which
		// signing key or which session secret to use does not get a
		// half-working service. The problems name settings, never values.
		var problems config.ValidationErrors
		if errors.As(err, &problems) {
			for _, p := range problems {
				slog.Error("configuration refused", "problem", p)
			}
		} else {
			slog.Error("configuration refused", "err", err)
		}
		slog.Error("startup refused: fix the configuration (explorer env edit), then: explorer restart")
		return config.ExitConfig
	}
	if settings.DevMode {
		slog.Warn("DEVELOPMENT MODE (EXPLORER_DEV_MODE): deployment configuration checks are skipped; never run this way on a host that serves real mail")
	}
	// Export the layered dotenv values, as the Python service's load_dotenv
	// did, so the AWS SDK's own settings (AWS_PROFILE, AWS_ENDPOINT_URL_S3,
	// AWS_CA_BUNDLE, ...) work from .env too.
	for k, v := range env {
		if os.Getenv(k) != v {
			_ = os.Setenv(k, v)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv, err := web.New(ctx, settings, web.Options{})
	if err != nil {
		slog.Error("startup refused", "err", err)
		return 1
	}
	defer func() { _ = srv.Close() }()

	httpServer := &http.Server{
		Addr:              settings.ListenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("explorer listening", "addr", settings.ListenAddr, "auth_mode", settings.AuthMode,
			"revision", version.Short())
		errc <- httpServer.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			slog.Error("listen", "err", err)
			return 1
		}
	case <-ctx.Done():
		slog.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			slog.Error("shutdown", "err", err)
			return 1
		}
	}
	return 0
}
