package ldapserver

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// gatedListener accepts connections whose writes wait for release.
type gatedListener struct {
	net.Listener
	writing chan struct{}
	release chan struct{}
}

func (l *gatedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &gatedConn{Conn: conn, writing: l.writing, release: l.release}, nil
}

type gatedConn struct {
	net.Conn
	writing chan struct{}
	release chan struct{}
}

func (c *gatedConn) Write(b []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	<-c.release
	return c.Conn.Write(b)
}

// countingConn counts the writes that go through it.
type countingConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *countingConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(b)
}

// A client can request StartTLS while the response of an earlier request is
// still being written. SetConn must then wait for that write instead of
// replacing the connection under the writer and the handlers that read it,
// and the responses that follow must go to the new connection.
func TestE2E_SetConnWaitsForResponseBeingWritten(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	ln := &gatedListener{Listener: tcp, writing: make(chan struct{}, 1), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(ln.release) })

	newConn := &countingConn{}
	switching := make(chan struct{})
	switched := make(chan struct{})

	server := NewServer()
	routes := NewRouteMux()
	routes.Delete(func(w ResponseWriter, m *Message) {
		w.Write(NewDeleteResponse(LDAPResultSuccess))
		// Handlers read the connection too, for instance to log the peer.
		// This one waits for the StartTLS handler and does it while that
		// handler is in SetConn, which the race detector reports if GetConn
		// does not take the lock. A handler that has returned by then is
		// not reported. The timeout keeps a failed test from blocking Stop.
		select {
		case <-switching:
		case <-time.After(2 * time.Second):
		}
		m.Client.Addr()
	})
	routes.Extended(func(w ResponseWriter, m *Message) {
		newConn.Conn = m.Client.GetConn()
		close(switching)
		m.Client.SetConn(newConn)
		close(switched)
		w.Write(NewExtendedResponse(LDAPResultSuccess))
	}).RequestName(NoticeOfStartTLS)
	server.Handle(routes)
	server.Listener = ln
	go server.serve()
	defer server.Stop()

	rawConn, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer rawConn.Close()
	// Runs first, so that a failed test does not leave Stop() waiting for
	// a gated write.
	defer release()

	sendRaw := func(messageID int, appPacket *ber.Packet) {
		env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Message")
		env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "messageID"))
		env.AppendChild(appPacket)
		rawConn.Write(env.Bytes())
	}

	// Delete (messageID=1): its response stays in the gated write.
	sendRaw(1, ber.NewString(ber.ClassApplication, ber.TypePrimitive, 10, "cn=x", "DelRequest"))
	select {
	case <-ln.writing:
	case <-time.After(2 * time.Second):
		t.Fatal("the delete response was not written")
	}

	// StartTLS (messageID=2), while that response is being written.
	extReq := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "ExtendedRequest")
	extReq.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, string(NoticeOfStartTLS), "requestName"))
	sendRaw(2, extReq)

	select {
	case <-switched:
		t.Fatal("SetConn returned while a response was being written to the old connection")
	case <-time.After(200 * time.Millisecond):
	}

	release()
	select {
	case <-switched:
	case <-time.After(2 * time.Second):
		t.Fatal("SetConn did not return once the response was written")
	}

	rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, messageID := range []int64{1, 2} {
		pkt, err := ber.ReadPacket(rawConn)
		if err != nil {
			t.Fatalf("read response %d: %v", messageID, err)
		}
		if got := pkt.Children[0].Value.(int64); got != messageID {
			t.Fatalf("got the response to messageID %d, expected %d", got, messageID)
		}
	}
	if writes := newConn.writes.Load(); writes != 1 {
		t.Errorf("%d writes went to the new connection, expected the StartTLS response only", writes)
	}
}
