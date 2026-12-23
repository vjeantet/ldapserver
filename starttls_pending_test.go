package ldapserver

import (
	"crypto/tls"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// startTLSTestConn starts a server whose StartTLS handler only answers
// Success, and returns a raw connection to it.
func startTLSTestConn(t *testing.T, setup func(*RouteMux)) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	server := NewServer()
	routes := NewRouteMux()
	routes.Extended(func(w ResponseWriter, m *Message) {
		w.Write(NewExtendedResponse(LDAPResultSuccess))
	}).RequestName(NoticeOfStartTLS)
	setup(routes)
	server.Handle(routes)
	server.Listener = ln
	go server.serve()
	t.Cleanup(server.Stop)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func rawMessage(messageID int, op *ber.Packet) []byte {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Message")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "messageID"))
	env.AppendChild(op)
	return env.Bytes()
}

func rawDelete(messageID int) []byte {
	return rawMessage(messageID, ber.NewString(ber.ClassApplication, ber.TypePrimitive, 10, "cn=x", "DelRequest"))
}

func rawAbandon(messageID, target int) []byte {
	return rawMessage(messageID, ber.NewInteger(ber.ClassApplication, ber.TypePrimitive, 16, target, "AbandonRequest"))
}

func rawStartTLS(messageID int) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "ExtendedRequest")
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, string(NoticeOfStartTLS), "requestName"))
	return rawMessage(messageID, op)
}

func expectResult(t *testing.T, conn net.Conn, messageID, resultCode int64) {
	t.Helper()
	pkt, err := ber.ReadPacket(conn)
	if err != nil {
		t.Fatalf("read response to messageID %d: %v", messageID, err)
	}
	if got := pkt.Children[0].Value.(int64); got != messageID {
		t.Fatalf("got the response to messageID %d, expected %d", got, messageID)
	}
	if got := pkt.Children[1].Children[0].Value.(int64); got != resultCode {
		t.Fatalf("messageID %d: got result code %d, expected %d", messageID, got, resultCode)
	}
}

// The request in front of StartTLS must be seen even when its goroutine has
// not been scheduled yet, hence the single write and the repetition. The
// refusal does not outlive the request.
func TestE2E_StartTLSRefusedWhileRequestOutstanding(t *testing.T) {
	release := make(chan struct{})
	conn := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Delete(func(w ResponseWriter, m *Message) {
			<-release
			w.Write(NewDeleteResponse(LDAPResultSuccess))
		})
	})

	// IDs stay below 128: goldap encodes larger ones without the leading
	// zero byte that keeps them positive.
	//
	// The deferred close runs before the cleanups of startTLSTestConn, so that a failed test
	// does not leave Stop waiting for the handler.
	defer close(release)

	for id := 1; id < 120; id += 3 {
		conn.Write(append(rawDelete(id), rawStartTLS(id+1)...))
		expectResult(t, conn, int64(id+1), LDAPResultOperationsError)
		release <- struct{}{}
		expectResult(t, conn, int64(id), LDAPResultSuccess)
		conn.Write(rawStartTLS(id + 2))
		expectResult(t, conn, int64(id+2), LDAPResultSuccess)
	}
}

// A search is outstanding until its SearchResultDone, not its first entry.
func TestE2E_StartTLSRefusedBetweenSearchEntries(t *testing.T) {
	release := make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	conn := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Delete(func(w ResponseWriter, m *Message) {
			w.Write(NewSearchResultEntry("cn=x"))
			w.Write(NewSearchResultReference("ldap://example.com/"))
			<-release
			w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
		})
	})

	conn.Write(rawDelete(1))
	for i := 0; i < 2; i++ {
		if _, err := ber.ReadPacket(conn); err != nil {
			t.Fatalf("read partial response: %v", err)
		}
	}
	conn.Write(rawStartTLS(2))
	expectResult(t, conn, 2, LDAPResultOperationsError)
	finish()
	expectResult(t, conn, 1, LDAPResultSuccess)
}

// A client that has its response has nothing outstanding, whatever the
// handler still does.
func TestE2E_StartTLSAcceptedWhileAnsweredHandlerRuns(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	conn := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Delete(func(w ResponseWriter, m *Message) {
			w.Write(NewDeleteResponse(LDAPResultSuccess))
			<-release
		})
	})

	conn.Write(rawDelete(1))
	expectResult(t, conn, 1, LDAPResultSuccess)
	conn.Write(rawStartTLS(2))
	expectResult(t, conn, 2, LDAPResultSuccess)
}

// Neither an abandoned request nor the AbandonRequest itself gets a response.
func TestE2E_StartTLSAcceptedAfterAbandon(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	conn := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Delete(func(w ResponseWriter, m *Message) { <-release })
		routes.Abandon(func(w ResponseWriter, m *Message) { <-release })
	})

	conn.Write(append(append(rawDelete(1), rawAbandon(2, 1)...), rawStartTLS(3)...))
	expectResult(t, conn, 3, LDAPResultSuccess)
}

// The sequence of a regular client: operations, StartTLS, then operations
// over TLS, with the handler pattern of the examples.
func TestE2E_StartTLSUpgradesConnection(t *testing.T) {
	https := httptest.NewTLSServer(nil)
	defer https.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	server := NewServer()
	routes := NewRouteMux()
	routes.Bind(func(w ResponseWriter, m *Message) {
		code := LDAPResultSuccess
		if _, isTLS := m.Client.GetConn().(*tls.Conn); !isTLS {
			code = LDAPResultConfidentialityRequired
		}
		w.Write(NewBindResponse(code))
	})
	routes.Extended(func(w ResponseWriter, m *Message) {
		tlsConn := tls.Server(m.Client.GetConn(), https.TLS)
		res := NewExtendedResponse(LDAPResultSuccess)
		res.SetResponseName(NoticeOfStartTLS)
		w.Write(res)
		if err := tlsConn.Handshake(); err != nil {
			t.Errorf("handshake: %v", err)
			return
		}
		m.Client.SetConn(tlsConn)
	}).RequestName(NoticeOfStartTLS)
	server.Handle(routes)
	server.Listener = ln
	go server.serve()
	defer server.Stop()

	conn, err := goldap.DialURL("ldap://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	conn.SetTimeout(5 * time.Second)

	if err := conn.Bind("cn=x", "secret"); !goldap.IsErrorWithCode(err, goldap.LDAPResultConfidentialityRequired) {
		t.Fatalf("bind before StartTLS: got %v, expected ConfidentialityRequired", err)
	}
	if err := conn.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	if err := conn.Bind("cn=x", "secret"); err != nil {
		t.Fatalf("bind over TLS: %v", err)
	}
}
