package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
)

type echoReq struct {
	ID     int64   `json:"id"`
	Name   string  `json:"name"`
	Active bool    `json:"active"`
	Score  float64 `json:"score"`
}

type echoResp struct {
	ID     int64   `json:"id"`
	Name   string  `json:"name"`
	Active bool    `json:"active"`
	Score  float64 `json:"score"`
	OK     bool    `json:"ok"`
}

type appBanner struct {
	Service string
	Version int
}

type bannerKey struct{}

var (
	helloBytes   = []byte("Hello, World!")
	reqIDCounter uint64
	wsUpgrader   = websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}
)

func writeReady(readyFile string, port int) {
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte(fmt.Sprintf("%d", port)), 0644)
	}
	fmt.Printf("READY %d\n", port)
}

func loadServerTLS(certFile, keyFile string, nextProtos []string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	}, nil
}

func registerW2Routes(mux *http.ServeMux) {
	stub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
	mux.HandleFunc("GET /api/v1/health", stub)
	mux.HandleFunc("GET /api/v1/version", stub)
	mux.HandleFunc("GET /api/v1/status", stub)
	mux.HandleFunc("GET /api/v1/users", stub)
	mux.HandleFunc("GET /api/v1/users/{id}", stub)
	mux.HandleFunc("GET /api/v1/users/{id}/profile", stub)
	mux.HandleFunc("GET /api/v1/users/{id}/settings", stub)
	mux.HandleFunc("GET /api/v1/users/{id}/tokens", stub)
	mux.HandleFunc("GET /api/v1/orgs", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/members", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/projects", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/projects/{pid}", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/projects/{pid}/issues", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/projects/{pid}/issues/{iid}", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/billing", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/audit", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/webhooks", stub)
	mux.HandleFunc("GET /api/v1/orgs/{org}/webhooks/{wid}", stub)
	mux.HandleFunc("GET /api/v1/teams/{team}/members", stub)
	mux.HandleFunc("GET /api/v1/teams/{team}/roles", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/branches", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/commits", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/pulls", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/pulls/{pr}", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/releases", stub)
	mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/tags", stub)
	mux.HandleFunc("GET /api/v1/deployments/{env}", stub)
	mux.HandleFunc("GET /api/v1/deployments/{env}/logs", stub)
	mux.HandleFunc("GET /api/v1/metrics/cpu", stub)
	mux.HandleFunc("GET /api/v1/metrics/mem", stub)
	mux.HandleFunc("GET /api/v1/metrics/net", stub)
	mux.HandleFunc("GET /api/v1/metrics/disk", stub)
	mux.HandleFunc("GET /api/v1/alerts", stub)
	mux.HandleFunc("GET /api/v1/alerts/{aid}", stub)
	mux.HandleFunc("GET /api/v1/notifications", stub)
	mux.HandleFunc("GET /api/v1/notifications/{nid}", stub)
	mux.HandleFunc("GET /api/v1/search/users", stub)
	mux.HandleFunc("GET /api/v1/search/repos", stub)
	mux.HandleFunc("GET /api/v1/search/issues", stub)
	mux.HandleFunc("GET /api/v1/admin/stats", stub)
	mux.HandleFunc("GET /api/v1/admin/flags", stub)
	mux.HandleFunc("GET /api/v1/admin/jobs", stub)
	mux.HandleFunc("GET /api/v1/admin/jobs/{jid}", stub)
	mux.HandleFunc("GET /api/v2/health", stub)
	mux.HandleFunc("GET /api/v2/users/{id}", stub)
	mux.HandleFunc("GET /api/v2/orgs/{org}/summary", stub)
	mux.HandleFunc("GET /static/{rest...}", stub)

	mux.HandleFunc("GET /api/v1/orgs/{org}/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		org := r.PathValue("org")
		id := r.PathValue("id")
		active := r.URL.Query().Get("active")
		if active == "" {
			active = "false"
		}
		out := fmt.Sprintf("org=%s,id=%s,active=%s", org, id, active)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(out))
	})
}

func main() {
	mode := flag.String("mode", "server-w1", "benchmark mode")
	port := flag.Int("port", 0, "listen port")
	cores := flag.Int("cores", 1, "GOMAXPROCS")
	cert := flag.String("cert", "", "cert pem")
	key := flag.String("key", "", "key pem")
	readyFile := flag.String("ready-file", "", "ready file")
	flag.Parse()

	if *cores > 0 {
		runtime.GOMAXPROCS(*cores)
	}

	mux := http.NewServeMux()
	var handler http.Handler = mux

	switch *mode {
	case "server-w1":
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", "13")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(helloBytes)
		})
	case "server-w2":
		registerW2Routes(mux)
	case "server-w3":
		mux.HandleFunc("POST /api/v1/echo", func(w http.ResponseWriter, r *http.Request) {
			var req echoReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			resp := echoResp{
				ID:     req.ID,
				Name:   req.Name,
				Active: req.Active,
				Score:  req.Score,
				OK:     true,
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		})
	case "server-w4-h1", "server-w4-h2-tls":
		isTLS := *mode == "server-w4-h2-tls"
		banner := appBanner{Service: "perno-bench", Version: 1}
		mux.HandleFunc("GET /api/v1/item", func(w http.ResponseWriter, r *http.Request) {
			b := r.Context().Value(bannerKey{}).(appBanner)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "%s:v%d", b.Service, b.Version)
		})
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rid := r.Header.Get("X-Request-Id")
			if rid == "" {
				n := atomic.AddUint64(&reqIDCounter, 1)
				rid = fmt.Sprintf("%016x", n)
			}
			w.Header().Set("X-Request-Id", rid)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if isTLS {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			ctx := context.WithValue(r.Context(), bannerKey{}, banner)
			mux.ServeHTTP(w, r.WithContext(ctx))
		})
	case "server-w5-ws":
		mux.HandleFunc("GET /ws", func(w http.ResponseWriter, r *http.Request) {
			conn, err := wsUpgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				mt, msg, err := conn.ReadMessage()
				if err != nil {
					break
				}
				if err := conn.WriteMessage(mt, msg); err != nil {
					break
				}
			}
		})
	default:
		log.Fatalf("unknown mode: %s", *mode)
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	srv := &http.Server{
		Handler: handler,
	}

	if *mode == "server-w4-h2-tls" {
		tlsCfg, err := loadServerTLS(*cert, *key, []string{"h2"})
		if err != nil {
			log.Fatal(err)
		}
		srv.TLSConfig = tlsCfg
		_ = http2.ConfigureServer(srv, &http2.Server{})
		ln = tls.NewListener(ln, tlsCfg)
	} else {
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}

	writeReady(*readyFile, actualPort)
	log.Fatal(srv.Serve(ln))
}
