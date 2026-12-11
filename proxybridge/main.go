// proxybridge exposes one TURN or SSTP node as a SOCKS5 proxy for Studio.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type config struct {
	Scheme     string `json:"scheme"`
	Server     string `json:"server"`
	Port       int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ServerName string `json:"tls_server_name"`
	CAFile     string `json:"ca_file"`
	Insecure   bool   `json:"insecure"`
	Realm      string `json:"realm"`
	MTU        int    `json:"mtu"`
	ListenPort int    `json:"listen_port"`
	ListenHost string `json:"listen_host"`
	ListenUser string `json:"listen_username"`
	ListenPass string `json:"listen_password"`
	ReadyFile  string `json:"ready_file"`
}

type dialFunc func(context.Context, string) (net.Conn, error)

type protocolError struct {
	code  string
	cause error
}

func (e protocolError) Error() string {
	return e.code
}
func (e protocolError) Unwrap() error { return e.cause }

var (
	diagMu     sync.Mutex
	diagByCode = make(map[string]int)
	diagWindow time.Time
	diagTotal  int
)

const (
	diagPerCodeLimit = 8
	diagGlobalLimit  = 128
)

// Callers log bridge-defined codes. Reset the quota so a long-running process
// can report failures after earlier bursts.
func diagnostic(code string) {
	diagMu.Lock()
	defer diagMu.Unlock()
	if time.Since(diagWindow) >= time.Minute {
		diagWindow = time.Now()
		diagTotal = 0
		clear(diagByCode)
	}
	if diagByCode[code] < diagPerCodeLimit && diagTotal < diagGlobalLimit {
		diagByCode[code]++
		diagTotal++
		fmt.Fprintln(os.Stderr, code)
	}
}

func reportError(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	code := err.Error()
	// Raw transport errors and peer reason strings may contain sensitive data.
	if len(code) > 64 || strings.IndexFunc(code, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_')
	}) >= 0 {
		code = "proxy_network_error"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		code = "proxy_timeout"
	}
	diagnostic(code)
}

func main() {
	path := flag.String("config", "", "path to private JSON configuration, or - for stdin")
	version := flag.Bool("version", false, "show supported protocols")
	flag.Parse()
	if *version {
		fmt.Println("colab-proxy-bridge (TURN RFC 6062; SSTP MS-CHAPv2)")
		return
	}
	// Dependencies use slog too; protocol diagnostics must never print secrets.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := run(*path); err != nil {
		reportError(err)
		os.Exit(1)
	}
}

func run(path string) error {
	f := os.Stdin
	if path != "-" {
		var err error
		f, err = os.Open(path)
		if err != nil {
			return errors.New("config_read_failed")
		}
	}
	var cfg config
	err := json.NewDecoder(io.LimitReader(f, 65536)).Decode(&cfg)
	f.Close()
	if err != nil || cfg.Insecure || cfg.Server == "" || cfg.Port < 1 || cfg.Port > 65535 ||
		cfg.ListenPort < 1 || cfg.ListenPort > 65535 {
		return errors.New("invalid_config")
	}
	// SSTP authenticates with MS-CHAPv2, so it always needs credentials.
	// TURN/TURNS may omit them on open servers that accept unauthenticated
	// allocations; those use the anonymous dialer chosen below.
	if (cfg.Username == "") != (cfg.Password == "") ||
		(cfg.Username == "" && (cfg.Scheme == "sstp" || cfg.Realm != "")) {
		return errors.New("invalid_config")
	}
	if cfg.Scheme == "sstp" && cfg.MTU != 0 && (cfg.MTU < 576 || cfg.MTU > 1400) {
		return errors.New("invalid_config")
	}
	if cfg.ServerName == "" {
		cfg.ServerName = cfg.Server
	}
	if cfg.ListenHost == "" {
		cfg.ListenHost = "127.0.0.1"
	}
	if (cfg.ListenHost != "127.0.0.1" && cfg.ListenHost != "0.0.0.0") ||
		(cfg.ListenUser == "") != (cfg.ListenPass == "") ||
		(cfg.ListenHost != "127.0.0.1" && cfg.ListenPass == "") ||
		len(cfg.ListenUser) > 255 || len(cfg.ListenPass) > 255 {
		return errors.New("invalid_socks_listener_config")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	// Reserve the SOCKS port before an expensive SSTP handshake. Otherwise a
	// different process can claim it during TLS/PPP negotiation, wasting a VPN
	// session and up to 30 seconds before we discover the bind failure.
	listener, err := net.Listen("tcp4", net.JoinHostPort(cfg.ListenHost, strconv.Itoa(cfg.ListenPort)))
	if err != nil {
		return errors.New("listen_failed")
	}
	defer listener.Close()
	var dial dialFunc
	var closeTunnel func()
	switch cfg.Scheme {
	case "turn", "turns":
		dial, err = cfg.startTURN(ctx)
		if err != nil {
			return err
		}
		closeTunnel = func() {}
	case "sstp":
		dial, closeTunnel, err = cfg.startSSTP(ctx, cancel)
		if err != nil {
			return err
		}
	default:
		return errors.New("unsupported_protocol")
	}
	defer closeTunnel()
	if cfg.ReadyFile != "" {
		if err := os.WriteFile(cfg.ReadyFile, []byte("ready\n"), 0600); err != nil {
			listener.Close()
			return errors.New("ready_write_failed")
		}
		defer os.Remove(cfg.ReadyFile)
	}
	fmt.Println("Colab proxy bridge ready (SOCKS5)")
	return serveSOCKS(ctx, listener, dial, cfg.ListenUser, cfg.ListenPass)
}

var (
	errTargetDNS    = errors.New("target_dns_failed")
	errTargetFamily = errors.New("target_address_family_unsupported")
)

// Resolve locally and pass only numeric targets to protocol clients. The helper
// never uses the ordinary TCP dialer for a target connection.
func dialResolved(ctx context.Context, target string, ipv4Only bool, dial func(context.Context, *net.TCPAddr) (net.Conn, error)) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errors.New("invalid_target")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid_target")
	}
	// Must not use net.DefaultResolver: yuhaiin's netapi package replaces it
	// with an uninitialized bootstrap resolver (see dns.go).
	ips, err := systemResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errTargetDNS
	}
	// Prefer IPv4 for common IPv4-only relays and SSTP IPCP networks.
	var ordered []net.IPAddr
	for _, ipv4 := range []bool{true, false} {
		for _, ip := range ips {
			if (ip.IP.To4() != nil) == ipv4 && (!ipv4Only || ipv4) {
				ordered = append(ordered, ip)
			}
		}
	}
	if len(ordered) == 0 {
		if len(ips) == 0 {
			return nil, errTargetDNS
		}
		return nil, errTargetFamily
	}
	err = errors.New("target_dial_failed")
	for i, ip := range ordered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Spread the remaining dial budget across the remaining
		// candidates so one black-holed address cannot starve the
		// rest; a single candidate keeps the whole budget.
		dialCtx := ctx
		var cancelDial context.CancelFunc
		if deadline, ok := ctx.Deadline(); ok && len(ordered)-i > 1 {
			if per := time.Until(deadline) / time.Duration(len(ordered)-i); per > 0 {
				dialCtx, cancelDial = context.WithTimeout(ctx, per)
			}
		}
		var conn net.Conn
		conn, err = dial(dialCtx, &net.TCPAddr{IP: ip.IP, Zone: ip.Zone, Port: port})
		if cancelDial != nil {
			cancelDial()
		}
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
