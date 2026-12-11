package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/stdnet"
	"github.com/pion/turn/v5"
)

// minDeadline returns the earlier of the caller's context deadline and
// now+floor. Binding exchanges and probes use it so a context without a
// deadline cannot block forever on a silent server (2026-11 review
// convergence: this "take-the-earlier" glue was previously duplicated in
// withTimeout / dialTURN / dialTURNAnonymous).
func minDeadline(ctx context.Context, floor time.Duration) time.Time {
	due, _ := ctx.Deadline()
	return cappedIODeadline(due, floor)
}

func cappedIODeadline(due time.Time, budget time.Duration) time.Time {
	limit := time.Now().Add(budget)
	if !due.IsZero() && due.Before(limit) {
		return due
	}
	return limit
}

func (c config) tlsConfig() (*tls.Config, error) {
	if c.Scheme == "turn" {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.ServerName}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, errors.New("ca_read_failed")
		}
		cfg.RootCAs, err = x509.SystemCertPool()
		if err != nil {
			cfg.RootCAs = x509.NewCertPool()
		}
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_invalid_pem")
		}
	}
	return cfg, nil
}

func dialServer(ctx context.Context, address string, cfg *tls.Config) (net.Conn, *net.TCPConn, error) {
	// dialer() attaches systemResolver: the server address may be a
	// hostname, and net.DefaultResolver is hijacked by yuhaiin (dns.go).
	raw, err := dialer().DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, protocolError{"server_connect_failed", err}
	}
	// ENG-P3-2（2026-11 审查）：comma-ok 断言——若未来 dialer 返回包装
	// conn（代理链 / 测试注入），旧的首接断言会让辅助进程直接 panic；
	// 改为受控错误码，启动路径经 Python known 映射展示。
	tcp, ok := raw.(*net.TCPConn)
	if !ok {
		raw.Close()
		return nil, nil, errors.New("server_transport_unsupported")
	}
	if cfg == nil {
		return raw, tcp, nil
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, nil, protocolError{"server_tls_failed_check_ca_sni", err}
	}
	return conn, tcp, nil
}

func (c config) startTURN(ctx context.Context) (dialFunc, error) {
	tlsConfig, err := c.tlsConfig()
	if err != nil {
		return nil, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	anonymous := c.Username == ""
	for _, ipv4 := range []bool{true, false} {
		if anonymous {
			err = c.probeTURNAnonymous(probeCtx, tlsConfig, ipv4)
		} else {
			_, err = c.dialTURN(probeCtx, nil, tlsConfig, ipv4)
		}
		if err == nil {
			break
		}
		var rejected *stun.TurnError
		if !errors.As(err, &rejected) || rejected.ErrorCodeAttr.Code != stun.CodeAddrFamilyNotSupported || !ipv4 {
			if rejected != nil {
				if anonymous && rejected.ErrorCodeAttr.Code == stun.CodeUnauthorized {
					return nil, errors.New("turn_credentials_required")
				}
				return nil, protocolError{"turn_allocate_failed_check_credentials_and_rfc6062", err}
			}
			return nil, err
		}
	}
	return func(ctx context.Context, target string) (net.Conn, error) {
		return dialResolved(ctx, target, false, func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
			if anonymous {
				return c.dialTURNAnonymous(ctx, addr, tlsConfig)
			}
			return c.dialTURN(ctx, addr, tlsConfig, addr.IP.To4() != nil)
		})
	}, nil
}

// A nil peer probes TCP Allocate and releases it without opening a data stream.
func (c config) dialTURN(ctx context.Context, peer *net.TCPAddr, tlsConfig *tls.Config, ipv4 bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	control, _, err := dialServer(ctx, net.JoinHostPort(c.Server, strconv.Itoa(c.Port)), tlsConfig)
	if err != nil {
		return nil, err
	}
	logger := &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled}
	family := turn.RequestedAddressFamilyIPv4
	if !ipv4 {
		family = turn.RequestedAddressFamilyIPv6
	}
	packet := &turnControlConn{
		Conn: control, realm: c.Realm, done: make(chan struct{}),
		grants: make(map[[stun.TransactionIDSize]byte]stun.Method),
	}
	client, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr: control.RemoteAddr().String(), Conn: packet,
		Username: c.Username, Password: c.Password, Realm: c.Realm,
		RequestedAddressFamily: family, LoggerFactory: logger,
		// Bound carrier sockets need no interface inventory. Avoid netlink
		// enumeration, which is unavailable in some unprivileged sandboxes.
		Net: &stdnet.Net{},
	})
	if err != nil {
		control.Close()
		return nil, errors.New("turn_client_failed")
	}
	packet.onReadError = client.Close
	success := false
	defer func() {
		if !success {
			client.Close()
			control.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { control.Close(); client.Close() })
	defer stop()
	if err := client.Listen(); err != nil {
		return nil, errors.New("turn_control_failed")
	}
	allocation, err := client.AllocateTCPWithContext(ctx)
	if err != nil {
		select {
		case <-packet.done:
			if errors.Is(packet.readErr, errTURNRealmMismatch) {
				return nil, errTURNRealmMismatch
			}
			return nil, protocolError{"turn_allocate_failed", packet.readErr}
		default:
			return nil, protocolError{"turn_allocate_failed_check_credentials_and_rfc6062", err}
		}
	}
	defer func() {
		if !success {
			allocation.Close()
		}
	}()
	if peer == nil {
		return nil, ctx.Err()
	}
	// RFC 6062 requires the same server transport address for both connections.
	data, tcp, err := dialServer(ctx, control.RemoteAddr().String(), tlsConfig)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			data.Close()
		}
	}()
	clearData, err := withTimeout(ctx, data)
	if err != nil {
		return nil, err
	}
	defer clearData()
	adapter := &turnDataConn{TCPConn: tcp, stream: data, binding: true}
	bound, err := allocation.DialTCPWithConn(adapter, "tcp", peer)
	if err != nil {
		return nil, protocolError{"turn_connect_failed_check_peer_policy", err}
	}
	adapter.binding = false
	if err := clearData(); err != nil {
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	success = true
	closed := make(chan struct{})
	managed := &managedConn{Conn: bound, cleanup: func() {
		close(closed)
		allocation.Close()
		client.Close()
		control.Close()
	}}
	go func() {
		select {
		case <-closed:
		case <-packet.done:
			managed.Close()
		}
	}()
	return managed, nil
}

// The control connection carries STUN only. Ignore inbound connection
// indications because this bridge never accepts inbound relay connections.
type turnControlConn struct {
	net.Conn
	realm       string
	done        chan struct{}
	readErr     error
	onReadError func()
	writeMu     sync.Mutex
	grantMu     sync.Mutex
	grants      map[[stun.TransactionIDSize]byte]stun.Method
}

var errTURNRealmMismatch = errors.New("turn_realm_mismatch")

func (c *turnControlConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		message, err := readSTUN(c.Conn)
		if err == nil && message.Type.Class == stun.ClassIndication {
			continue
		}
		if err == nil && len(message.Raw) > len(p) {
			err = errors.New("turn_control_frame_too_large")
		}
		if err == nil && message.Type.Class != stun.ClassSuccessResponse && message.Type.Class != stun.ClassErrorResponse {
			err = errors.New("turn_unexpected_stun_response")
		}
		if err == nil {
			err = c.applyGrant(message)
		}
		if err != nil {
			c.readErr = err
			close(c.done)
			c.onReadError()
			return 0, nil, err
		}
		return copy(p, message.Raw), c.RemoteAddr(), nil
	}
}

func (c *turnControlConn) applyGrant(message *stun.Message) error {
	c.grantMu.Lock()
	method, tracked := c.grants[message.TransactionID]
	delete(c.grants, message.TransactionID)
	c.grantMu.Unlock()
	if !tracked {
		return nil
	}
	if message.Type.Method != method {
		return errors.New("turn_unexpected_stun_response")
	}
	if message.Type.Class == stun.ClassSuccessResponse {
		lifetime, err := allocationLifetime(message)
		if err != nil {
			return err
		}
		return c.SetReadDeadline(time.Now().Add(lifetime))
	}
	if method == stun.MethodAllocate {
		var code stun.ErrorCodeAttribute
		var realm stun.Realm
		if code.GetFrom(message) == nil {
			if code.Code == stun.CodeAddrFamilyNotSupported {
				return stunError(message)
			}
			if c.realm != "" && code.Code == stun.CodeUnauthorized &&
				realm.GetFrom(message) == nil && realm.String() != c.realm {
				return errTURNRealmMismatch
			}
		}
	}
	return nil
}

func (c *turnControlConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return 0, err
	}
	message := &stun.Message{Raw: p}
	if err := message.Decode(); err != nil {
		return 0, err
	}
	if method := message.Type.Method; method == stun.MethodAllocate || method == stun.MethodRefresh {
		c.grantMu.Lock()
		c.grants[message.TransactionID] = method
		c.grantMu.Unlock()
	}
	return c.Write(p)
}

// Pion expects TCP socket methods. During ConnectionBind, validate the STUN
// response before handing it to Pion and leave application bytes buffered in TLS.
type turnDataConn struct {
	*net.TCPConn
	stream  net.Conn
	binding bool
	request *stun.Message
	reply   []byte
}

func (c *turnDataConn) Read(p []byte) (int, error) {
	if !c.binding {
		return c.stream.Read(p)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.reply == nil {
		response, err := readSTUN(c.stream)
		if err != nil {
			return 0, err
		}
		if err := checkTURNResponse(c.request, response); err != nil {
			return 0, err
		}
		// Pion represents the total frame size as uint16.
		if len(response.Raw) > 65535 {
			return 0, errors.New("turn_bind_frame_too_large")
		}
		c.reply = response.Raw
	}
	n := copy(p, c.reply)
	c.reply = c.reply[n:]
	return n, nil
}
func (c *turnDataConn) Write(p []byte) (int, error) {
	if c.binding {
		request, err := readSTUN(bytes.NewReader(p))
		if err != nil {
			return 0, err
		}
		c.request = request
	}
	return c.stream.Write(p)
}
func (c *turnDataConn) Close() error                       { return c.stream.Close() }
func (c *turnDataConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *turnDataConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *turnDataConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
func (c *turnDataConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{c.stream}, r)
}
func (c *turnDataConn) CloseWrite() error {
	if tlsConn, ok := c.stream.(*tls.Conn); ok {
		return tlsConn.CloseWrite()
	}
	return c.TCPConn.CloseWrite()
}

type managedConn struct {
	net.Conn
	once     sync.Once
	cleanup  func()
	closeErr error
}

func (c *managedConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.Conn.Close()
		c.cleanup()
	})
	return c.closeErr
}
func (c *managedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}
