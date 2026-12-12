package ldapserver

import (
	"crypto/tls"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gldap "github.com/go-ldap/ldap/v3"
)

type panicReport struct {
	addr      string
	recovered any
	stackLen  int
}

func startPanicTestServer(t *testing.T, onPanic PanicHandler, setup ...func(*Server, *RouteMux)) (string, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	server := NewServer()
	server.OnPanic = onPanic

	routes := NewRouteMux()
	routes.Bind(func(w ResponseWriter, m *Message) {
		r := m.GetBindRequest()
		if strings.Contains(string(r.Name()), "boom") {
			panic("boom handler panic")
		}
		w.Write(NewBindResponse(LDAPResultSuccess))
	})

	for _, fn := range setup {
		fn(server, routes)
	}

	server.Handle(routes)
	server.Listener = ln

	serveDone := make(chan struct{})
	go func() {
		_ = server.serve()
		close(serveDone)
	}()

	stop := func() {
		time.Sleep(200 * time.Millisecond)
		server.Stop()
		<-serveDone
	}

	return ln.Addr().String(), stop
}

func TestHandlerPanicDropsOnlyItsConnection(t *testing.T) {
	reports := make(chan panicReport, 1)
	addr, stop := startPanicTestServer(t, func(conn net.Conn, recovered any, stack []byte) {
		peer := "unknown"
		if conn != nil && conn.RemoteAddr() != nil {
			peer = conn.RemoteAddr().String()
		}
		select {
		case reports <- panicReport{addr: peer, recovered: recovered, stackLen: len(stack)}:
		default:
		}
	})
	defer stop()

	// The panicking client: its connection goes down with the panic.
	evil, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial evil: %v", err)
	}
	_ = evil.Bind("cn=boom", "secret")
	_ = evil.Close()

	select {
	case rep := <-reports:
		if !strings.HasPrefix(rep.addr, "127.0.0.1:") {
			t.Errorf("OnPanic addr = %q, want 127.0.0.1 client", rep.addr)
		}
		if rep.recovered != "boom handler panic" {
			t.Errorf("OnPanic recovered = %v, want handler value", rep.recovered)
		}
		if rep.stackLen == 0 {
			t.Error("OnPanic stack is empty")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnPanic hook never fired for the panicking connection")
	}

	// Everyone else is unaffected.
	good, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial good: %v", err)
	}
	defer good.Close()
	if err := good.Bind("cn=ok", "secret"); err != nil {
		t.Fatalf("bind after panic = %v, want success", err)
	}
}

// panicCollector returns an OnPanic hook and the channel it reports to.
func panicCollector() (PanicHandler, chan any) {
	reports := make(chan any, 4)
	return func(_ net.Conn, recovered any, _ []byte) {
		select {
		case reports <- recovered:
		default:
		}
	}, reports
}

func expectPanicReport(t *testing.T, reports chan any, want any) {
	t.Helper()
	select {
	case got := <-reports:
		if got != want {
			t.Errorf("OnPanic recovered = %v, want %v", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnPanic hook never fired")
	}
}

func expectBindOK(t *testing.T, addr string) {
	t.Helper()
	good, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial good: %v", err)
	}
	defer good.Close()
	if err := good.Bind("cn=ok", "secret"); err != nil {
		t.Fatalf("bind after panic = %v, want success", err)
	}
}

// Without a hook the panic is still recovered (and goes to Logger).
func TestHandlerPanicWithoutHookKeepsServing(t *testing.T) {
	addr, stop := startPanicTestServer(t, nil)
	defer stop()

	evil, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial evil: %v", err)
	}
	defer evil.Close()
	if err := evil.Bind("cn=boom", "secret"); err == nil {
		t.Error("panicking bind succeeded, want a dropped connection")
	}

	expectBindOK(t, addr)
}

// StartTLS is handled on the connection goroutine itself, not in a
// request goroutine: a panic there must be contained the same way.
func TestStartTLSHandlerPanicDropsOnlyItsConnection(t *testing.T) {
	hook, reports := panicCollector()
	addr, stop := startPanicTestServer(t, hook, func(_ *Server, routes *RouteMux) {
		routes.Extended(func(ResponseWriter, *Message) {
			panic("boom starttls")
		}).RequestName(NoticeOfStartTLS)
	})
	defer stop()

	evil, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial evil: %v", err)
	}
	defer evil.Close()
	if err := evil.StartTLS(&tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Error("panicking StartTLS succeeded, want a dropped connection")
	}

	expectPanicReport(t, reports, "boom starttls")
	expectBindOK(t, addr)
}

func TestOnNewConnectionPanicDropsOnlyItsConnection(t *testing.T) {
	hook, reports := panicCollector()
	var conns atomic.Int32
	addr, stop := startPanicTestServer(t, hook, func(s *Server, _ *RouteMux) {
		s.OnNewConnection = func(net.Conn) error {
			if conns.Add(1) == 1 {
				panic("boom new connection")
			}
			return nil
		}
	})
	defer stop()

	evil, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial evil: %v", err)
	}
	defer evil.Close()
	if err := evil.Bind("cn=ok", "secret"); err == nil {
		t.Error("bind on a connection whose OnNewConnection panicked succeeded")
	}

	expectPanicReport(t, reports, "boom new connection")
	expectBindOK(t, addr)
}

// A request still running on the panicking connection is signalled
// through Done and the connection tears down without wedging Stop().
func TestHandlerPanicAbandonsSiblingRequests(t *testing.T) {
	hook, reports := panicCollector()
	started := make(chan struct{})
	abandoned := make(chan struct{})
	addr, stop := startPanicTestServer(t, hook, func(_ *Server, routes *RouteMux) {
		routes.Search(func(_ ResponseWriter, m *Message) {
			close(started)
			select {
			case <-m.Done:
				close(abandoned)
			case <-time.After(5 * time.Second):
			}
		})
	})
	defer stop()

	conn, err := gldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	searchErr := make(chan error, 1)
	go func() {
		_, err := conn.Search(gldap.NewSearchRequest("dc=example,dc=com",
			gldap.ScopeWholeSubtree, gldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", nil, nil))
		searchErr <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("search handler never started")
	}

	_ = conn.Bind("cn=boom", "secret")
	expectPanicReport(t, reports, "boom handler panic")

	select {
	case <-abandoned:
	case <-time.After(3 * time.Second):
		t.Fatal("sibling request was not signalled through Done")
	}
	select {
	case err := <-searchErr:
		if err == nil {
			t.Error("search on the dropped connection succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("search on the dropped connection never returned")
	}

	expectBindOK(t, addr)
}
