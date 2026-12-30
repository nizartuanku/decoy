package decoy

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/nizartuanku/decoy/core"
)

// Up to 0.2.1 a honeypot whose port was taken at start-up stayed "armed" on
// the dashboard while nothing listened.
func TestHoneypot_TakenPortIsNotArmed(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	st := NewMemStore()
	d := Deployment{ID: "hp1", Kind: KindHoneypot, Label: "old ssh", Service: "ssh", Port: busy.Addr().(*net.TCPAddr).Port}
	if err := st.PutDeployment(d); err != nil {
		t.Fatal(err)
	}
	sup := NewSupervisor(&TripSink{Decoy: st})
	sup.BindHost = "127.0.0.1"
	defer sup.StopAll()
	if err := sup.Restore(d); err == nil {
		t.Fatal("the port is taken; Restore must say so")
	}
	c := New(st)
	c.Problem = func(d Deployment) string { return sup.Problem(d.ID) }
	state := func() core.Finding {
		t.Helper()
		got, err := c.Collect(context.Background(), core.Target{Canonical: "hp1"})
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		if err := got[0].ValidateForIngest(); err != nil {
			t.Fatal(err)
		}
		return got[0]
	}
	if f := state(); f.Check != "trap.not-listening" || f.Severity != core.SeverityHigh || !strings.Contains(f.Title, "address already in use") {
		t.Fatalf("a dead honeypot reads as: %+v", f)
	}
	if got := sup.Retry(); len(got) != 0 {
		t.Fatalf("still taken, yet reported open: %+v", got)
	}
	busy.Close()
	if got := sup.Retry(); len(got) != 1 {
		t.Fatalf("the freed port was not picked up: %+v", got)
	}
	if f := state(); f.Check != "trap.armed" {
		t.Fatalf("after recovery: %+v", f)
	}
}

func TestHoneypot_DeletedTrapIsNotRetried(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sup := NewSupervisor(&TripSink{Decoy: NewMemStore()})
	sup.BindHost = "127.0.0.1"
	defer sup.StopAll()
	_ = sup.Restore(Deployment{ID: "x", Kind: KindHoneypot, Port: busy.Addr().(*net.TCPAddr).Port})
	sup.Stop("x")
	busy.Close()
	if got := sup.Retry(); len(got) != 0 || sup.Problem("x") != "" {
		t.Fatalf("a deleted trap came back: %+v", got)
	}
}
