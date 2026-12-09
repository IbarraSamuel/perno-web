package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"sync/atomic"

	"github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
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

var reqIDCounter uint64

func writeReady(readyFile string, port int) {
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte(fmt.Sprintf("%d", port)), 0644)
	}
	fmt.Printf("READY %d\n", port)
}

func registerW2Routes(app *fiber.App) {
	stub := func(c *fiber.Ctx) error {
		return c.SendString("ok")
	}
	app.Get("/api/v1/health", stub)
	app.Get("/api/v1/version", stub)
	app.Get("/api/v1/status", stub)
	app.Get("/api/v1/users", stub)
	app.Get("/api/v1/users/:id", stub)
	app.Get("/api/v1/users/:id/profile", stub)
	app.Get("/api/v1/users/:id/settings", stub)
	app.Get("/api/v1/users/:id/tokens", stub)
	app.Get("/api/v1/orgs", stub)
	app.Get("/api/v1/orgs/:org", stub)
	app.Get("/api/v1/orgs/:org/members", stub)
	app.Get("/api/v1/orgs/:org/projects", stub)
	app.Get("/api/v1/orgs/:org/projects/:pid", stub)
	app.Get("/api/v1/orgs/:org/projects/:pid/issues", stub)
	app.Get("/api/v1/orgs/:org/projects/:pid/issues/:iid", stub)
	app.Get("/api/v1/orgs/:org/billing", stub)
	app.Get("/api/v1/orgs/:org/audit", stub)
	app.Get("/api/v1/orgs/:org/webhooks", stub)
	app.Get("/api/v1/orgs/:org/webhooks/:wid", stub)
	app.Get("/api/v1/teams/:team/members", stub)
	app.Get("/api/v1/teams/:team/roles", stub)
	app.Get("/api/v1/repos/:owner/:repo", stub)
	app.Get("/api/v1/repos/:owner/:repo/branches", stub)
	app.Get("/api/v1/repos/:owner/:repo/commits", stub)
	app.Get("/api/v1/repos/:owner/:repo/pulls", stub)
	app.Get("/api/v1/repos/:owner/:repo/pulls/:pr", stub)
	app.Get("/api/v1/repos/:owner/:repo/releases", stub)
	app.Get("/api/v1/repos/:owner/:repo/tags", stub)
	app.Get("/api/v1/deployments/:env", stub)
	app.Get("/api/v1/deployments/:env/logs", stub)
	app.Get("/api/v1/metrics/cpu", stub)
	app.Get("/api/v1/metrics/mem", stub)
	app.Get("/api/v1/metrics/net", stub)
	app.Get("/api/v1/metrics/disk", stub)
	app.Get("/api/v1/alerts", stub)
	app.Get("/api/v1/alerts/:aid", stub)
	app.Get("/api/v1/notifications", stub)
	app.Get("/api/v1/notifications/:nid", stub)
	app.Get("/api/v1/search/users", stub)
	app.Get("/api/v1/search/repos", stub)
	app.Get("/api/v1/search/issues", stub)
	app.Get("/api/v1/admin/stats", stub)
	app.Get("/api/v1/admin/flags", stub)
	app.Get("/api/v1/admin/jobs", stub)
	app.Get("/api/v1/admin/jobs/:jid", stub)
	app.Get("/api/v2/health", stub)
	app.Get("/api/v2/users/:id", stub)
	app.Get("/api/v2/orgs/:org/summary", stub)
	app.Get("/static/*", stub)

	app.Get("/api/v1/orgs/:org/users/:id", func(c *fiber.Ctx) error {
		org := c.Params("org")
		id := c.Params("id")
		active := c.Query("active", "false")
		return c.SendString(fmt.Sprintf("org=%s,id=%s,active=%s", org, id, active))
	})
}

func main() {
	mode := flag.String("mode", "server-w1", "benchmark mode")
	port := flag.Int("port", 0, "listen port")
	cores := flag.Int("cores", 1, "GOMAXPROCS")
	readyFile := flag.String("ready-file", "", "ready file")
	_ = flag.String("cert", "", "unused (fiber is H1.1-only)")
	_ = flag.String("key", "", "unused (fiber is H1.1-only)")
	flag.Parse()

	if *cores > 0 {
		runtime.GOMAXPROCS(*cores)
	}

	if *mode == "server-w4-h2-tls" {
		log.Fatal("N/A (H1.1-only): fiber/fasthttp does not support HTTP/2")
	}

	app := fiber.New(fiber.Config{
		DisableStartupMessage: true,
	})

	switch *mode {
	case "server-w1":
		app.Get("/", func(c *fiber.Ctx) error {
			return c.SendString("Hello, World!")
		})
	case "server-w2":
		registerW2Routes(app)
	case "server-w3":
		app.Post("/api/v1/echo", func(c *fiber.Ctx) error {
			var req echoReq
			if err := c.BodyParser(&req); err != nil {
				return c.SendStatus(fiber.StatusBadRequest)
			}
			return c.JSON(echoResp{
				ID:     req.ID,
				Name:   req.Name,
				Active: req.Active,
				Score:  req.Score,
				OK:     true,
			})
		})
	case "server-w4-h1":
		banner := appBanner{Service: "perno-bench", Version: 1}
		app.Use(func(c *fiber.Ctx) error {
			c.Locals("banner", banner)
			rid := c.Get("X-Request-Id")
			if rid == "" {
				n := atomic.AddUint64(&reqIDCounter, 1)
				rid = fmt.Sprintf("%016x", n)
			}
			err := c.Next()
			c.Set("X-Request-Id", rid)
			c.Set("X-Content-Type-Options", "nosniff")
			c.Set("X-Frame-Options", "DENY")
			c.Set("Referrer-Policy", "no-referrer")
			return err
		})
		app.Get("/api/v1/item", func(c *fiber.Ctx) error {
			b := c.Locals("banner").(appBanner)
			return c.SendString(fmt.Sprintf("%s:v%d", b.Service, b.Version))
		})
	case "server-w5-ws":
		app.Use("/ws", func(c *fiber.Ctx) error {
			if websocket.IsWebSocketUpgrade(c) {
				return c.Next()
			}
			return fiber.ErrUpgradeRequired
		})
		app.Get("/ws", websocket.New(func(c *websocket.Conn) {
			for {
				mt, msg, err := c.ReadMessage()
				if err != nil {
					break
				}
				if err := c.WriteMessage(mt, msg); err != nil {
					break
				}
			}
		}))
	default:
		log.Fatalf("unknown mode: %s", *mode)
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	writeReady(*readyFile, actualPort)
	log.Fatal(app.Listener(ln))
}
