// Package live feeds the dashboard's Live page: every trap touch as it
// happens, drawn from the address that touched it to the trap it touched.
//
// It stores nothing beyond a small in-memory ring, and it never forwards what
// makes a trap a secret or what an intruder typed. A message carries the time,
// the source address, the trap's kind, service and port, and a small number
// that stands for the trap on this page. Trap labels, token ids, hostnames,
// user agents, captured credentials and first bytes stay on the dashboard (see
// the tests, which feed marker strings through every such field and scan the
// stream for them). A wall screen showing the bait file's name would tell an
// insider which file is bait.
package live

import (
	"encoding/json"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	// DefaultCap is how many trips per second are forwarded to viewers. A
	// scanner hammering a honeypot can exceed it; the counters stay exact.
	DefaultCap = 30
	// MaxSubscribers bounds concurrent viewers.
	MaxSubscribers = 4

	ringSize  = 64
	subBuffer = 128
	maxTraps  = 4096 // trap numbers kept; further traps share number 0
)

// Msg is one Server-Sent Event: a name and a JSON payload.
type Msg struct {
	Event string
	Data  []byte
}

// Trip is what the pipeline hands the hub for one trap touch.
type Trip struct {
	Key      string // the deployment id; never sent, only mapped to a number
	Kind     string
	Service  string
	Port     int
	SourceIP string
	Severity string
}

// Trap is one armed trap as the page may show it.
type Trap struct {
	Key     string // the deployment id; never sent
	Kind    string
	Service string
	Port    int
}

type window struct{ buckets [60]int32 }

func (w *window) sum() int {
	n := 0
	for _, b := range w.buckets {
		n += int(b)
	}
	return n
}

// Hub fans trips out to subscribers. All methods are safe for concurrent use.
// Trip never blocks: a subscriber that cannot keep up is dropped.
type Hub struct {
	mu      sync.Mutex
	now     func() time.Time
	cap     int
	tokens  float64
	lastTok time.Time

	sec     int64
	perSec  window // trips per second, last minute
	drawn   window
	min     int64
	perMin  window // trips per minute, last hour
	lastAt  time.Time
	numbers map[string]int
	traps   func() []Trap

	ring []Msg
	subs map[chan Msg]struct{}
}

// New returns a hub. traps lists the armed traps; it may be nil.
func New(traps func() []Trap) *Hub {
	return &Hub{
		now: time.Now, cap: DefaultCap, tokens: DefaultCap,
		numbers: map[string]int{}, traps: traps, subs: map[chan Msg]struct{}{},
	}
}

// SetClock replaces the time source (tests).
func (h *Hub) SetClock(now func() time.Time) {
	h.mu.Lock()
	h.now = now
	h.lastTok = time.Time{}
	h.mu.Unlock()
}

// number returns the small page-local number that stands for a trap.
func (h *Hub) number(key string) int {
	if n, ok := h.numbers[key]; ok {
		return n
	}
	if len(h.numbers) >= maxTraps {
		return 0
	}
	n := len(h.numbers) + 1
	h.numbers[key] = n
	return n
}

func (h *Hub) advance(t time.Time) (secIdx, minIdx int) {
	s := t.Unix()
	if h.sec == 0 {
		h.sec, h.min = s, s/60
	}
	gap := s - h.sec
	if gap > 60 {
		gap = 60
	}
	for i := int64(1); i <= gap; i++ {
		idx := int((h.sec + i) % 60)
		h.perSec.buckets[idx], h.drawn.buckets[idx] = 0, 0
	}
	if s > h.sec {
		h.sec = s
	}
	m := s / 60
	mgap := m - h.min
	if mgap > 60 {
		mgap = 60
	}
	for i := int64(1); i <= mgap; i++ {
		h.perMin.buckets[int((h.min+i)%60)] = 0
	}
	if m > h.min {
		h.min = m
	}
	return int(h.sec % 60), int(h.min % 60)
}

type tripMsg struct {
	T       int64  `json:"t"`
	Trap    int    `json:"trap"`
	Kind    string `json:"kind"`
	Service string `json:"service,omitempty"`
	Port    int    `json:"port,omitempty"`
	IP      string `json:"ip"`
	Sev     string `json:"sev"`
}

// Trip counts one trap touch and, within the per-second cap, forwards it.
func (h *Hub) Trip(t Trip) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	si, mi := h.advance(now)
	h.perSec.buckets[si]++
	h.perMin.buckets[mi]++
	h.lastAt = now
	n := h.number(t.Key)

	if !h.lastTok.IsZero() {
		h.tokens += now.Sub(h.lastTok).Seconds() * float64(h.cap)
		if h.tokens > float64(h.cap) {
			h.tokens = float64(h.cap)
		}
	}
	h.lastTok = now
	if h.tokens < 1 {
		return
	}
	h.tokens--
	h.drawn.buckets[si]++
	b, err := json.Marshal(tripMsg{
		T: now.UnixMilli(), Trap: n, Kind: t.Kind, Service: t.Service, Port: t.Port,
		IP: publicIP(t.SourceIP), Sev: t.Severity,
	})
	if err != nil {
		return
	}
	// The ring is kept whether or not anyone is watching, so a viewer who
	// opens the page after an alert still sees what was touched.
	if len(h.ring) >= ringSize {
		copy(h.ring, h.ring[1:])
		h.ring = h.ring[:ringSize-1]
	}
	m := Msg{Event: "trip", Data: b}
	h.ring = append(h.ring, m)
	h.broadcast(m)
}

// publicIP passes an address through and hides anything else a listener might
// have recorded in its place.
func publicIP(s string) string {
	if net.ParseIP(s) != nil {
		return s
	}
	return "unknown"
}

type trapMsg struct {
	N       int    `json:"n"`
	Kind    string `json:"kind"`
	Service string `json:"service,omitempty"`
	Port    int    `json:"port,omitempty"`
}

type statsMsg struct {
	PerMin  int       `json:"per_min"`
	PerHour int       `json:"per_hour"`
	Sampled int       `json:"sampled_1_in"`
	LastAt  int64     `json:"last_at"`
	Traps   []trapMsg `json:"traps"`
	Now     int64     `json:"now"`
}

// Stats builds the once-a-second summary. Exposed for tests and for Run.
func (h *Hub) Stats() Msg {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statsLocked()
}

func (h *Hub) statsLocked() Msg {
	now := h.now()
	h.advance(now)
	var list []trapMsg
	if h.traps != nil {
		for _, t := range h.traps() {
			list = append(list, trapMsg{N: h.number(t.Key), Kind: t.Kind, Service: t.Service, Port: t.Port})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].N < list[j].N })
	}
	if list == nil {
		list = []trapMsg{}
	}
	prev := int((h.sec + 59) % 60)
	seen, drawn := int(h.perSec.buckets[prev]), int(h.drawn.buckets[prev])
	ratio := 1
	if drawn > 0 && seen > drawn {
		ratio = (seen + drawn/2) / drawn
	}
	var last int64
	if !h.lastAt.IsZero() {
		last = h.lastAt.UnixMilli()
	}
	b, _ := json.Marshal(statsMsg{
		PerMin: h.perSec.sum(), PerHour: h.perMin.sum(), Sampled: ratio,
		LastAt: last, Traps: list, Now: now.UnixMilli(),
	})
	return Msg{Event: "stats", Data: b}
}

// Run emits a stats message every second while there are viewers, until stop
// is closed.
func (h *Hub) Run(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			h.mu.Lock()
			if len(h.subs) > 0 {
				h.broadcast(h.statsLocked())
			}
			h.mu.Unlock()
		}
	}
}

func (h *Hub) broadcast(m Msg) {
	for ch := range h.subs {
		select {
		case ch <- m:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// Subscribe registers a viewer. It returns the channel to read from, already
// holding the current stats and the recent trips, and a function that
// unregisters. ok is false when MaxSubscribers viewers are connected.
func (h *Hub) Subscribe() (ch <-chan Msg, cancel func(), ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= MaxSubscribers {
		return nil, func() {}, false
	}
	c := make(chan Msg, subBuffer+ringSize+1)
	c <- h.statsLocked()
	for _, m := range h.ring {
		c <- m
	}
	h.subs[c] = struct{}{}
	return c, func() {
		h.mu.Lock()
		if _, live := h.subs[c]; live {
			delete(h.subs, c)
			close(c)
		}
		h.mu.Unlock()
	}, true
}

// Subscribers reports how many viewers are connected.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
