package main

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestSSTPStartupClosesStalledCarrierOnCancel(t *testing.T) {
	listener := tcpListener(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := config{Scheme: "sstp", Server: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
		ServerName: "127.0.0.1", Username: "studio", Password: "fixture"}
	result := make(chan error, 1)
	go func() {
		_, closeTunnel, err := cfg.startSSTP(ctx, cancel)
		if closeTunnel != nil {
			closeTunnel()
		}
		result <- err
	}()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	carrier, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	carrier.SetReadDeadline(time.Now().Add(3 * time.Second))
	var clientHello [1]byte
	if _, err := io.ReadFull(carrier, clientHello[:]); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("SSTP reported ready without a TLS response")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not interrupt SSTP startup")
	}
	if _, err := io.Copy(io.Discard, carrier); !errors.Is(err, io.EOF) && err != nil {
		t.Fatalf("carrier did not close after cancellation: %v", err)
	}
}
