package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKSRequiresConfiguredCredentials(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
		want     []byte
	}{
		{"valid credentials", "secret", []byte{1, 0}},
		{"wrong password", "wrong!", []byte{1, 1}},
		{"no authentication offered", "", []byte{5, 255}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(time.Second))
			authenticated := make(chan bool, 1)
			go func() {
				defer server.Close()
				authenticated <- authenticateSOCKS(server, "studio", "secret")
			}()

			greeting := []byte{5, 1, 0}
			if tc.password != "" {
				greeting[2] = 2
			}
			if _, err := client.Write(greeting); err != nil {
				t.Fatal(err)
			}
			var reply [2]byte
			if tc.password != "" {
				if _, err := io.ReadFull(client, reply[:]); err != nil || reply != [2]byte{5, 2} {
					t.Fatalf("authentication method = %v, error = %v", reply, err)
				}
				request := append([]byte("\x01\x06studio\x06"), tc.password...)
				if _, err := client.Write(request); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := io.ReadFull(client, reply[:]); err != nil || !bytes.Equal(reply[:], tc.want) {
				t.Fatalf("authentication reply = %v, want %v, error = %v", reply, tc.want, err)
			}
			if got := <-authenticated; got != (tc.password == "secret") {
				t.Fatalf("authentication result = %v", got)
			}
		})
	}
}
