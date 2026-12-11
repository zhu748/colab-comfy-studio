package main

// Anonymous-allocation TURN support (RFC 6062 over raw STUN).
//
// The Pion TURN client always expects the RFC 5766 long-term-credential
// dance: it treats the first Allocate response as a 401 challenge and
// unconditionally reads NONCE/REALM from it (client.go sendAllocateRequest).
// Open TURN servers that accept unauthenticated allocations reply with a
// bare success response, so Pion fails with an attribute error even though
// the allocation succeeded.
//
// When credentials are omitted the bridge verifies an anonymous allocation
// at startup. The raw dialer mirrors Pion's RFC 6062 flow
// without credentials: Allocate, Connect(peer), then a second connection
// running ConnectionBind, followed by application bytes and periodic
// Refresh requests that fail closed.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/pion/stun/v4"
)

const stunHeaderSize = 20
const rawControlIOBudget = 10 * time.Second

// peerAddrSetter writes XOR-PEER-ADDRESS (same wire format as
// XORMappedAddress, different attribute type).
type peerAddrSetter stun.XORMappedAddress

func (s peerAddrSetter) AddTo(m *stun.Message) error {
	return stun.XORMappedAddress(s).AddToAs(m, stun.AttrXORPeerAddress)
}

func readSTUN(conn io.Reader) (*stun.Message, error) {
	var header [stunHeaderSize]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if !stun.IsMessage(header[:]) || length%4 != 0 {
		return nil, errors.New("turn_invalid_stun_frame")
	}
	raw := make([]byte, stunHeaderSize+length)
	copy(raw, header[:])
	if _, err := io.ReadFull(conn, raw[stunHeaderSize:]); err != nil {
		return nil, err
	}
	response := &stun.Message{Raw: raw}
	if err := response.Decode(); err != nil {
		return nil, errors.New("turn_invalid_stun_frame")
	}
	return response, nil
}

func checkTURNResponse(request, response *stun.Message) error {
	if response.TransactionID != request.TransactionID || response.Type.Method != request.Type.Method ||
		(response.Type.Class != stun.ClassSuccessResponse && response.Type.Class != stun.ClassErrorResponse) {
		return errors.New("turn_unexpected_stun_response")
	}
	return nil
}

// The control stream can also carry indications and replies to earlier transactions.
func rawSTUNTransaction(conn net.Conn, request *stun.Message) (*stun.Message, error) {
	if _, err := conn.Write(request.Raw); err != nil {
		return nil, err
	}
	for {
		response, err := readSTUN(conn)
		if err != nil {
			return nil, err
		}
		if response.Type.Class == stun.ClassIndication {
			continue
		}
		if response.TransactionID != request.TransactionID {
			continue
		}
		if err := checkTURNResponse(request, response); err != nil {
			return nil, err
		}
		return response, nil
	}
}

// withTimeout gives the setup owner both the bounded I/O deadline and the
// ability to interrupt an already-open socket on cancellation. The returned
// release must succeed before handing the socket to another owner.
func withTimeout(ctx context.Context, conn net.Conn) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(minDeadline(ctx, rawControlIOBudget)); err != nil {
		return nil, err
	}
	clear := func() error { return conn.SetDeadline(time.Time{}) }
	if ctx.Done() == nil {
		return sync.OnceValue(clear), nil
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		// SetDeadline interrupts reads and writes without racing the owner's
		// regular Close. If the socket cannot update its deadline, close it.
		if err := conn.SetDeadline(time.Now()); err != nil {
			conn.Close()
		}
		close(interrupted)
	})
	return sync.OnceValue(func() error {
		if !stop() {
			<-interrupted // never clear a deadline concurrently with the callback
		}
		if err := ctx.Err(); err != nil {
			return err // cancellation won; a caller must not transfer this socket
		}
		return clear()
	}), nil
}

func allocateRequest(ipv4 bool) *stun.Message {
	setters := []stun.Setter{
		stun.TransactionID,
		stun.NewType(stun.MethodAllocate, stun.ClassRequest),
		stun.RawAttribute{Type: stun.AttrRequestedTransport, Value: []byte{6, 0, 0, 0}}, // 6 = TCP (RFC 6062)
	}
	if !ipv4 {
		// IPv4 is the default when REQUESTED-ADDRESS-FAMILY is absent.
		setters = append(setters, stun.RawAttribute{Type: stun.AttrRequestedAddressFamily, Value: []byte{2, 0, 0, 0}})
	}
	return stun.MustBuild(append(setters, stun.Fingerprint)...)
}

func stunError(response *stun.Message) error {
	var code stun.ErrorCodeAttribute
	if err := code.GetFrom(response); err == nil {
		return &stun.TurnError{StunMessageType: response.Type, ErrorCodeAttr: code}
	}
	return errors.New("turn_missing_error_code")
}

func (c config) probeTURNAnonymous(ctx context.Context, tlsConfig *tls.Config, ipv4 bool) error {
	control, _, err := dialServer(ctx, net.JoinHostPort(c.Server, strconv.Itoa(c.Port)), tlsConfig)
	if err != nil {
		return err
	}
	defer control.Close()
	clear, err := withTimeout(ctx, control)
	if err != nil {
		return err
	}
	defer clear()
	response, err := rawSTUNTransaction(control, allocateRequest(ipv4))
	if err != nil {
		return err
	}
	if response.Type.Class == stun.ClassErrorResponse {
		return stunError(response)
	}
	if _, err := allocationLifetime(response); err != nil {
		return err
	}
	// Release the probe allocation. A silent response must not delay startup.
	release := stun.MustBuild(
		stun.TransactionID,
		stun.NewType(stun.MethodRefresh, stun.ClassRequest),
		stun.RawAttribute{Type: stun.AttrLifetime, Value: make([]byte, 4)},
		stun.Fingerprint,
	)
	_, _ = control.Write(release.Raw)
	return ctx.Err()
}

func allocationLifetime(response *stun.Message) (time.Duration, error) {
	value, err := response.Get(stun.AttrLifetime)
	if errors.Is(err, stun.ErrAttributeNotFound) && response.Type.Method == stun.MethodAllocate {
		return 600 * time.Second, nil
	}
	if err != nil || len(value) != 4 || binary.BigEndian.Uint32(value) == 0 {
		return 0, errors.New("turn_invalid_allocation_lifetime")
	}
	return time.Duration(binary.BigEndian.Uint32(value)) * time.Second, nil
}

type rawAllocation struct {
	control  net.Conn
	lifetime time.Duration
	closed   chan struct{}
	once     sync.Once
}

func (a *rawAllocation) stop() {
	a.once.Do(func() { close(a.closed); a.control.Close() })
}

// refreshInterval schedules the next refresh inside the granted window:
// half the granted lifetime with a small floor, and strictly before the
// expiry. The old fixed floor of 5s delayed the first refresh past the
// expiry of allocations granted less than 10 seconds.
func refreshInterval(granted time.Duration) time.Duration {
	if granted <= 0 {
		return 0
	}
	interval := granted / 2
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	if interval >= granted { // sub-second grants
		interval = granted / 3
	}
	if interval <= 0 {
		interval = time.Millisecond
	}
	return interval
}

// startRefresh keeps the allocation alive; a failed refresh fails closed by
// closing the control connection and notifying the data side.
//
// RFC 5766 section 6.2 lets the server grant less time than requested, so
// the next refresh follows the LIFETIME returned by each response. The old
// loop kept the interval derived from the Allocate response: a server that
// reduced the lifetime let the allocation expire between refreshes.
func (a *rawAllocation) startRefresh(grantedAt time.Time, kill func()) {
	go func() {
		// The control socket was owned by setup until now. The initial grant
		// already ran during Permission / Connect / Bind, not from handoff.
		timer := time.NewTimer(time.Until(grantedAt.Add(refreshInterval(a.lifetime))))
		defer timer.Stop()
		granted := a.lifetime
		for {
			select {
			case <-a.closed:
				return
			case <-timer.C:
			}
			if time.Since(grantedAt) >= granted {
				// A stalled scheduler can wake after the known grant has expired.
				diagnostic("turn_allocation_expired")
				kill()
				return
			}
			// A pending Refresh is not a confirmed grant. The existing I/O
			// budget may be shorter, but must not extend the previous lifetime.
			expires := grantedAt.Add(granted)
			if err := a.control.SetDeadline(cappedIODeadline(expires, rawControlIOBudget)); err != nil {
				a.stop()
				kill()
				return
			}
			refresh := stun.MustBuild(
				stun.TransactionID,
				stun.NewType(stun.MethodRefresh, stun.ClassRequest),
				stun.RawAttribute{Type: stun.AttrLifetime,
					Value: binary.BigEndian.AppendUint32(nil, uint32(a.lifetime/time.Second))},
				stun.Fingerprint,
			)
			response, err := rawSTUNTransaction(a.control, refresh)
			grantedAt = time.Now()
			clearErr := a.control.SetDeadline(time.Time{})
			select {
			case <-a.closed:
				return
			default:
			}
			if err != nil || clearErr != nil || !grantedAt.Before(expires) || response.Type.Class != stun.ClassSuccessResponse {
				diagnostic("turn_refresh_failed")
				kill()
				return
			}
			granted, err = allocationLifetime(response)
			if err != nil {
				diagnostic("turn_invalid_refresh_lifetime")
				kill()
				return
			}
			timer.Reset(time.Until(grantedAt.Add(refreshInterval(granted))))
		}
	}()
}

// dialTURNAnonymous implements outbound RFC 6062 relaying without
// credentials: Allocate → Connect(peer) → ConnectionBind on a second
// connection, then plain relayed bytes.
func (c config) dialTURNAnonymous(ctx context.Context, peer *net.TCPAddr, tlsConfig *tls.Config) (_ net.Conn, err error) {
	serverAddr := net.JoinHostPort(c.Server, strconv.Itoa(c.Port))
	control, _, err := dialServer(ctx, serverAddr, tlsConfig)
	if err != nil {
		return nil, err
	}
	var data net.Conn
	complete := false
	defer func() {
		if !complete {
			if data != nil {
				data.Close()
			}
			control.Close()
			if cause := ctx.Err(); cause != nil {
				err = cause
			}
		}
	}()
	clearControl, err := withTimeout(ctx, control)
	if err != nil {
		return nil, err
	}
	defer clearControl()

	allocate := allocateRequest(peer.IP.To4() != nil)
	response, err := rawSTUNTransaction(control, allocate)
	if err != nil {
		return nil, err
	}
	if response.Type.Class != stun.ClassSuccessResponse {
		return nil, protocolError{"turn_allocate_failed", stunError(response)}
	}
	grantedAt := time.Now()
	lifetime, err := allocationLifetime(response)
	if err != nil {
		return nil, err
	}

	// CreatePermission for the peer before Connect, matching the Pion client
	// and the edgetunnel Worker implementation: some servers reject a Connect
	// for a peer without an installed permission.
	permission := stun.MustBuild(
		stun.TransactionID,
		stun.NewType(stun.MethodCreatePermission, stun.ClassRequest),
		peerAddrSetter{IP: peer.IP, Port: peer.Port},
		stun.Fingerprint,
	)
	response, err = rawSTUNTransaction(control, permission)
	if err != nil {
		return nil, err
	}
	if response.Type.Class != stun.ClassSuccessResponse {
		return nil, protocolError{"turn_permission_failed", stunError(response)}
	}

	connect := stun.MustBuild(
		stun.TransactionID,
		stun.NewType(stun.MethodConnect, stun.ClassRequest),
		peerAddrSetter{IP: peer.IP, Port: peer.Port},
		stun.Fingerprint,
	)
	response, err = rawSTUNTransaction(control, connect)
	if err != nil {
		return nil, err
	}
	if response.Type.Class != stun.ClassSuccessResponse {
		return nil, protocolError{"turn_connect_failed", stunError(response)}
	}
	cid, err := response.Get(stun.AttrConnectionID)
	if err != nil || len(cid) != 4 {
		return nil, errors.New("turn_connection_id_missing")
	}

	// RFC 6062 requires the same server transport address for both
	// connections, exactly like the Pion path.
	data, _, err = dialServer(ctx, control.RemoteAddr().String(), tlsConfig)
	if err != nil {
		return nil, err
	}
	// Keep a floor on the binding exchange even when the caller passes a
	// context without a deadline: a silent server would otherwise block
	// this dial forever instead of failing within seconds.
	clearData, err := withTimeout(ctx, data)
	if err != nil {
		return nil, err
	}
	defer clearData()
	bind := stun.MustBuild(
		stun.TransactionID,
		stun.NewType(stun.MethodConnectionBind, stun.ClassRequest),
		stun.RawAttribute{Type: stun.AttrConnectionID, Value: cid},
		stun.Fingerprint,
	)
	if _, err := data.Write(bind.Raw); err != nil {
		return nil, err
	}
	bindResponse, err := readSTUN(data)
	if err != nil {
		return nil, err
	}
	if err := checkTURNResponse(bind, bindResponse); err != nil {
		return nil, err
	}
	if bindResponse.Type.Class != stun.ClassSuccessResponse {
		return nil, protocolError{"turn_connection_bind_failed", stunError(bindResponse)}
	}
	// Stop and join both setup callbacks before starting connection-owned work.
	// A later cancel of the dial context must not touch either transferred socket.
	if err := clearData(); err != nil {
		return nil, err
	}
	if err := clearControl(); err != nil {
		return nil, err
	}
	if time.Since(grantedAt) >= lifetime {
		// The setup owner still owns both sockets; never hand off a stale grant.
		return nil, errors.New("turn_allocation_expired_during_setup")
	}
	complete = true

	// Single ownership: rawAllocation.stop() is the ONLY closer of the
	// closed channel (and of control). kill() delegates there and closes
	// the data connection exactly once. Previously kill guarded the same
	// channel with a second sync.Once, so the refresh-failure path
	// (stop followed by kill) panicked with "close of closed channel"
	// and crashed the whole bridge process.
	allocation := &rawAllocation{control: control, lifetime: lifetime, closed: make(chan struct{})}
	var dataOnce sync.Once
	kill := func() {
		allocation.stop()
		dataOnce.Do(func() { data.Close() })
	}
	allocation.startRefresh(grantedAt, kill)
	// The dial context is cancelled by handleSOCKS right after this returns
	// (same as the Pion path): the connection must survive it, ownership is
	// purely cleanup-driven from here on.
	return &managedConn{Conn: data, cleanup: allocation.stop}, nil
}
