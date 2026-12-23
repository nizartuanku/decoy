package live

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newHub(traps func() []Trap) (*Hub, *clock) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	h := New(traps)
	h.SetClock(c.now)
	return h, c
}

func trip(key string) Trip {
	return Trip{Key: key, Kind: "honeypot", Service: "ssh", Port: 2222, SourceIP: "198.51.100.23", Severity: "critical"}
}

func drain(ch <-chan Msg) []Msg {
	var out []Msg
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, m)
		default:
			return out
		}
	}
}

func count(ms []Msg, event string) int {
	n := 0
	for _, m := range ms {
		if m.Event == event {
			n++
		}
	}
	return n
}

func TestTripReachesViewerWithoutTheTrapID(t *testing.T) {
	const secret = "tok-UNGUESSABLE-9f3a"
	h, _ := newHub(func() []Trap { return []Trap{{Key: secret, Kind: "honeypot", Service: "ssh", Port: 2222}} })
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	h.Trip(trip(secret))
	ms := append(drain(ch), h.Stats())
	if count(ms, "trip") != 1 {
		t.Fatalf("trip not forwarded: %d messages", len(ms))
	}
	for _, m := range ms {
		s := string(m.Data)
		if strings.Contains(s, secret) {
			t.Fatalf("the deployment id leaked into a %q message: %s", m.Event, s)
		}
	}
	last := string(ms[len(ms)-1].Data)
	if !strings.Contains(last, `"traps":[{"n":1,"kind":"honeypot","service":"ssh","port":2222}]`) {
		t.Fatalf("stats should list the trap by number: %s", last)
	}
	if !strings.Contains(string(ms[1].Data), `"trap":1`) {
		t.Fatalf("the trip should point at trap 1: %s", ms[1].Data)
	}
}

// The source address field is whatever a listener recorded; anything that is
// not an address must not be shown.
func TestOnlyAnAddressIsShownAsSource(t *testing.T) {
	h, _ := newHub(nil)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	drain(ch)
	x := trip("a")
	x.SourceIP = "SECRET-MARKER not-an-address"
	h.Trip(x)
	ms := drain(ch)
	if len(ms) != 1 || strings.Contains(string(ms[0].Data), "SECRET-MARKER") || !strings.Contains(string(ms[0].Data), `"ip":"unknown"`) {
		t.Fatalf("non-address source was forwarded: %v", ms)
	}
}

func TestFloodIsCappedAndCountedExactly(t *testing.T) {
	h, c := newHub(nil)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	drain(ch)
	for s := 0; s < 5; s++ {
		for i := 0; i < 1000; i++ {
			c.t = c.t.Add(time.Millisecond)
			h.Trip(trip("a"))
		}
		got, limit := count(drain(ch), "trip"), DefaultCap
		if s == 0 {
			limit = 2 * DefaultCap
		}
		if got > limit+1 || got == 0 {
			t.Fatalf("second %d: %d trips forwarded, cap %d", s, got, limit)
		}
	}
	st := string(h.Stats().Data)
	if !strings.Contains(st, `"per_min":5000`) || !strings.Contains(st, `"per_hour":5000`) {
		t.Fatalf("counters are not exact under a flood: %s", st)
	}
	if strings.Contains(st, `"sampled_1_in":1,`) {
		t.Fatalf("sampling ratio should be above 1: %s", st)
	}
}

func TestWindowsForget(t *testing.T) {
	h, c := newHub(nil)
	h.Trip(trip("a"))
	c.t = c.t.Add(2 * time.Minute)
	st := string(h.Stats().Data)
	if !strings.Contains(st, `"per_min":0`) || !strings.Contains(st, `"per_hour":1`) {
		t.Fatalf("after two minutes: %s", st)
	}
	c.t = c.t.Add(61 * time.Minute)
	if st = string(h.Stats().Data); !strings.Contains(st, `"per_hour":0`) {
		t.Fatalf("after an hour: %s", st)
	}
	if !strings.Contains(st, `"last_at":1800000000000`) {
		t.Fatalf("last trip time should be kept: %s", st)
	}
}

// A viewer who opens the page after an alert must still see what was touched.
func TestTripWithNoViewerIsReplayed(t *testing.T) {
	h, _ := newHub(nil)
	h.Trip(trip("a"))
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	ms := drain(ch)
	if count(ms, "stats") != 1 || count(ms, "trip") != 1 {
		t.Fatalf("replay: %d stats, %d trips", count(ms, "stats"), count(ms, "trip"))
	}
}

func TestStalledViewerIsDroppedAndTripDoesNotBlock(t *testing.T) {
	h, c := newHub(nil)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			c.t = c.t.Add(50 * time.Millisecond)
			h.Trip(trip("a"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Trip blocked on a viewer that does not read")
	}
	if h.Subscribers() != 0 {
		t.Fatal("stalled viewer was not dropped")
	}
	for range ch {
	}
}

func TestTrapNumbersAreStableAndBounded(t *testing.T) {
	h, _ := newHub(nil)
	h.mu.Lock()
	a, b, a2 := h.number("a"), h.number("b"), h.number("a")
	for i := 0; i < maxTraps+10; i++ {
		h.number(strings.Repeat("k", i%9) + time.Duration(i).String())
	}
	n := len(h.numbers)
	over := h.number("one-too-many")
	h.mu.Unlock()
	if a != 1 || b != 2 || a2 != 1 {
		t.Fatalf("numbers not stable: %d %d %d", a, b, a2)
	}
	if n > maxTraps || over != 0 {
		t.Fatalf("number table not bounded: %d entries, overflow number %d", n, over)
	}
}

func TestSSERefusesFifthViewer(t *testing.T) {
	h, _ := newHub(nil)
	for i := 0; i < MaxSubscribers; i++ {
		h.Subscribe()
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/decoy/live", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
}
