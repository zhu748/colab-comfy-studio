package main

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/sstp"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/dataplane"
	client "github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/session"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/wireguard"
)

func (c config) startSSTP(ctx context.Context, cancel context.CancelFunc) (dialFunc, func(), error) {
	// Go's Unix system roots honor SSL_CERT_FILE. Set it before the first TLS
	// operation in this dedicated process; other nodes have separate processes.
	if c.CAFile != "" {
		if runtime.GOOS != "linux" {
			return nil, nil, errors.New("sstp_custom_ca_requires_linux")
		}
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, nil, errors.New("ca_read_failed")
		}
		if !x509.NewCertPool().AppendCertsFromPEM(pem) {
			return nil, nil, errors.New("ca_invalid_pem")
		}
		if err := os.Setenv("SSL_CERT_FILE", c.CAFile); err != nil {
			return nil, nil, errors.New("ca_setenv_failed")
		}
	}
	packets := newSSTPPackets()
	name := "v2o-sstp-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	release, err := dataplane.RegisterVirtualTUN(name, packets)
	if err != nil {
		return nil, nil, errors.New("sstp_packet_bridge_failed")
	}
	defer release()
	handshakeCtx, stopHandshake := context.WithTimeout(ctx, 30*time.Second)
	defer stopHandshake()
	var carrier net.Conn
	// Cancel the full handshake on process shutdown, including library calls
	// that do not themselves attach the caller's context to every read.
	carrierDial := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		// dialer() attaches systemResolver: net.DefaultResolver is
		// hijacked by yuhaiin's netapi package (see dns.go), and the
		// carrier address may be a hostname.
		raw, err := dialer().DialContext(dialCtx, "tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
		if err != nil {
			return nil, err
		}
		// The timeout covers DNS/TCP/TLS/HTTP/PPP together, rather than giving
		// HTTP a fresh 30 seconds after a slow TCP connection. The library's
		// HTTP handshake does not itself watch the context.
		deadline, _ := handshakeCtx.Deadline()
		if err := raw.SetDeadline(deadline); err != nil {
			raw.Close()
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { raw.Close() })
		carrier = &managedConn{Conn: raw, cleanup: func() { stop() }}
		return carrier, nil
	}
	session, result, err := sstp.Dial(handshakeCtx, sstp.Config{
		Server: c.ServerName, Port: c.Port, Username: c.Username, Password: c.Password,
		TUNName: name, DialContext: carrierDial,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		if carrier != nil {
			carrier.Close()
		}
		packets.Close()
		// Auth refusal must win over the deadline check: a server that
		// rejects credentials right at the 30s edge would otherwise be
		// misreported as a timeout and misdirect debugging.
		if errors.Is(err, client.ErrAuth) {
			return nil, nil, errors.New("sstp_auth_failed_requires_mschapv2")
		}
		var timeout net.Error
		if handshakeCtx.Err() != nil || (errors.As(err, &timeout) && timeout.Timeout()) {
			return nil, nil, errors.New("sstp_handshake_timeout")
		}
		var unknownCA x509.UnknownAuthorityError
		var hostname x509.HostnameError
		var invalidCert x509.CertificateInvalidError
		if errors.As(err, &unknownCA) || errors.As(err, &hostname) || errors.As(err, &invalidCert) {
			return nil, nil, errors.New("sstp_tls_failed_check_ca_sni")
		}
		return nil, nil, errors.New("sstp_handshake_failed_check_tls_credentials_and_mschapv2")
	}
	if handshakeCtx.Err() != nil {
		session.Close()
		packets.Close()
		return nil, nil, errors.New("sstp_handshake_timeout")
	}
	if err := carrier.SetDeadline(time.Time{}); err != nil {
		session.Close()
		packets.Close()
		return nil, nil, errors.New("sstp_carrier_deadline_failed")
	}
	ip, valid := netip.AddrFromSlice(result.AssignedIP)
	if !valid || !ip.Unmap().Is4() || ip.IsUnspecified() {
		session.Close()
		packets.Close()
		return nil, nil, errors.New("sstp_ipv4_address_missing")
	}
	mtu := c.MTU
	if mtu == 0 {
		mtu = 1400
	}
	network, err := wireguard.CreateLightweightNetTUN([]netip.Prefix{netip.PrefixFrom(ip.Unmap(), 32)}, mtu)
	if err != nil {
		session.Close()
		packets.Close()
		return nil, nil, errors.New("sstp_network_stack_failed")
	}
	packets.attach(network)
	go func() {
		session.Wait(ctx)
		if ctx.Err() == nil {
			diagnostic("sstp_session_ended")
			cancel()
		}
	}()
	dial := func(ctx context.Context, target string) (net.Conn, error) {
		return dialResolved(ctx, target, true, func(ctx context.Context, peer *net.TCPAddr) (net.Conn, error) {
			conn, err := network.DialContextTCP(ctx, peer)
			if err != nil {
				return nil, protocolError{"sstp_target_connect_failed", err}
			}
			return conn, nil
		})
	}
	return dial, func() { session.Close(); packets.Close() }, nil
}

type sstpPackets struct {
	ready   chan struct{}
	closed  chan struct{}
	mu      sync.Mutex
	network *wireguard.LightweightNetTun
}

func newSSTPPackets() *sstpPackets {
	return &sstpPackets{ready: make(chan struct{}), closed: make(chan struct{})}
}
func (p *sstpPackets) attach(n *wireguard.LightweightNetTun) {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.closed:
		n.Close()
	default:
		p.network = n
		close(p.ready)
	}
}
func (p *sstpPackets) await() (*wireguard.LightweightNetTun, error) {
	select {
	case <-p.closed:
		return nil, io.ErrClosedPipe
	case <-p.ready:
		select {
		case <-p.closed:
			return nil, io.ErrClosedPipe
		default:
		}
		return p.network, nil
	}
}
func (p *sstpPackets) Read(b []byte) (int, error) {
	n, err := p.await()
	if err != nil {
		return 0, err
	}
	return n.ReadPacket(b)
}
func (p *sstpPackets) Write(b []byte) (int, error) {
	n, err := p.await()
	if err != nil {
		return 0, err
	}
	err = n.InjectPacket(b)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}
func (p *sstpPackets) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.closed:
		return nil
	default:
		close(p.closed)
	}
	if p.network != nil {
		p.network.Close()
	}
	return nil
}
