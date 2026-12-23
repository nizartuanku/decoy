package decoy

import (
	"strings"
	"testing"

	"github.com/nizartuanku/decoy/live"
	"github.com/nizartuanku/decoy/store"
)

// A real trip, with everything a listener records, must reach the Live hub
// without the label, the token id or anything the intruder typed.
func TestTripSinkFeedsLiveHubWithoutSecrets(t *testing.T) {
	dstore, fstore := NewMemStore(), store.NewMemStore()
	d := Deployment{ID: "tok-UNGUESSABLE-77", Kind: KindHoneypot, Label: "2026_salaries.xlsx", Service: "ssh", Port: 2222}
	if err := dstore.PutDeployment(d); err != nil {
		t.Fatal(err)
	}
	hub := live.New(func() []live.Trap {
		return []live.Trap{{Key: d.ID, Kind: string(d.Kind), Service: d.Service, Port: d.Port}}
	})
	ch, cancel, _ := hub.Subscribe()
	defer cancel()
	sink := &TripSink{Store: fstore, Decoy: dstore}
	sink.OnTrip = func(tr Trip) {
		hub.Trip(live.Trip{Key: tr.DeploymentID, Kind: string(tr.Kind), Service: d.Service, Port: d.Port,
			SourceIP: tr.SourceIP, Severity: tr.Kind.TripSeverity()})
	}
	err := sink.Record(Trip{DeploymentID: d.ID, Kind: d.Kind, Label: d.Label, SourceIP: "198.51.100.23",
		Detail: map[string]any{"captured_username": "root", "captured_password": "hunter2-MARKER", "first_bytes": "SSH-2.0-MARKER", "user_agent": "curl-MARKER"}})
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	trips := 0
	for len(ch) > 0 {
		m := <-ch
		if m.Event == "trip" {
			trips++
		}
		all.WriteString(string(m.Data) + "\n")
	}
	all.WriteString(string(hub.Stats().Data))
	s := all.String()
	if trips != 1 || !strings.Contains(s, `"ip":"198.51.100.23"`) || !strings.Contains(s, `"sev":"critical"`) {
		t.Fatalf("trip not forwarded as expected:\n%s", s)
	}
	for _, leak := range []string{d.ID, d.Label, "salaries", "MARKER", "hunter2", "root"} {
		if strings.Contains(s, leak) {
			t.Fatalf("%q leaked into the Live stream:\n%s", leak, s)
		}
	}
}
