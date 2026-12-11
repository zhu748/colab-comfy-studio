package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

func tcpListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func TestAuthenticatedTURNSStartupAndRelay(t *testing.T) {
	certificate := httptest.NewTLSServer(nil)
	t.Cleanup(certificate.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	listener := tcpListener(t)
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "fixture.invalid",
		AuthHandler: func(request *turn.RequestAttributes) (string, []byte, bool) {
			return request.Username, turn.GenerateAuthKey(request.Username, request.Realm, "password"), true
		},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: tls.NewListener(listener, certificate.TLS),
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1",
			},
			PermissionHandler: func(net.Addr, net.IP) bool { return true },
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	cfg := config{Scheme: "turns", Server: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
		ServerName: "127.0.0.1", CAFile: caFile, Username: "studio", Password: "password", Realm: "fixture.invalid"}
	for _, tc := range []struct{ name, password, realm, sni, want string }{
		{"credentials required", "", "", "127.0.0.1", "turn_credentials_required"},
		{"wrong password", "wrong", "fixture.invalid", "127.0.0.1", "turn_allocate_failed_check_credentials_and_rfc6062"},
		{"wrong realm", "password", "wrong", "127.0.0.1", "turn_realm_mismatch"},
		{"wrong SNI", "password", "fixture.invalid", "wrong.invalid", "server_tls_failed_check_ca_sni"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			bad.Password, bad.Realm, bad.ServerName = tc.password, tc.realm, tc.sni
			if bad.Password == "" {
				bad.Username = ""
			}
			if _, err := bad.startTURN(t.Context()); err == nil || err.Error() != tc.want {
				t.Fatalf("startup error = %v, want %s", err, tc.want)
			}
		})
	}
	dial, err := cfg.startTURN(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	target := tcpListener(t)
	go func() {
		if conn, err := target.Accept(); err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			request := make([]byte, len("turn through tls"))
			if _, err := io.ReadFull(conn, request); err == nil {
				conn.Write(request)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	conn, err := dial(ctx, target.Addr().String())
	cancel() // The data stream must outlive the setup context.
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(conn, "turn through tls"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("turn through tls"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "turn through tls" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestAnonymousTURNConnectionBindAndRefresh(t *testing.T) {
	listener := tcpListener(t)
	serverErr := make(chan error, 1)
	go func() { serverErr <- serveAnonymousTURNFixture(listener) }()
	cfg := config{Scheme: "turn", Server: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}
	dial, err := cfg.startTURN(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	conn, err := dial(ctx, "127.0.0.1:443")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	got, err := io.ReadAll(conn)
	if string(got) != "ready" || (err != nil && !errors.Is(err, net.ErrClosed)) {
		t.Fatalf("relayed payload = %q, %v", got, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func serveAnonymousTURNFixture(listener net.Listener) error {
	for _, methods := range [][]stun.Method{
		{stun.MethodAllocate, stun.MethodRefresh}, // Startup probe and deallocation.
		{stun.MethodAllocate, stun.MethodCreatePermission, stun.MethodConnect},
	} {
		control, err := listener.Accept()
		if err != nil {
			return err
		}
		defer control.Close()
		control.SetDeadline(time.Now().Add(4 * time.Second))
		for _, method := range methods {
			if len(methods) == 2 && method == stun.MethodRefresh {
				request, err := readSTUN(control)
				if err != nil || request.Type.Method != stun.MethodRefresh {
					return errors.New("probe did not release the allocation")
				}
				continue
			}
			if err := replyTURNFixture(control, method, nil); err != nil {
				return err
			}
		}
		if len(methods) == 2 {
			continue
		}
		data, err := listener.Accept()
		if err != nil {
			return err
		}
		defer data.Close()
		data.SetDeadline(time.Now().Add(4 * time.Second))
		if err := replyTURNFixture(data, stun.MethodConnectionBind, []byte("ready")); err != nil {
			return err
		}
		// A zero lifetime in Refresh terminates the otherwise-open data socket.
		if err := replyTURNFixture(control, stun.MethodRefresh, nil); err != nil {
			return err
		}
		var b [1]byte
		_, err = data.Read(b[:])
		if !errors.Is(err, io.EOF) {
			return errors.New("data socket stayed open after allocation expired")
		}
	}
	return nil
}

func replyTURNFixture(conn net.Conn, want stun.Method, payload []byte) error {
	request, err := readSTUN(conn)
	if err != nil {
		return err
	}
	if request.Type.Method != want {
		return errors.New("unexpected TURN fixture request")
	}
	setters := []stun.Setter{stun.NewType(want, stun.ClassSuccessResponse), stun.NewTransactionIDSetter(request.TransactionID)}
	switch want {
	case stun.MethodAllocate:
		setters = append(setters, stun.RawAttribute{Type: stun.AttrLifetime, Value: binary.BigEndian.AppendUint32(nil, 2)})
	case stun.MethodRefresh:
		setters = append(setters, stun.RawAttribute{Type: stun.AttrLifetime, Value: make([]byte, 4)})
	case stun.MethodConnect:
		setters = append(setters, stun.RawAttribute{Type: stun.AttrConnectionID, Value: []byte{0, 0, 0, 1}})
	}
	_, err = conn.Write(append(stun.MustBuild(setters...).Raw, payload...))
	return err
}
