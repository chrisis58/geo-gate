package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSchedule(t *testing.T) {
	p := example(t)
	if !strings.Contains(timerText(p), "OnCalendar=*-*-* 03:00:00") {
		t.Fatal(timerText(p))
	}
	p.Update.Frequency = "weekly"
	if !strings.Contains(timerText(p), "OnCalendar=Mon *-*-* 03:00:00") {
		t.Fatal(timerText(p))
	}
	p.Enabled = false
	if timerText(p) != "" {
		t.Fatal("disabled")
	}
}

func TestPending(t *testing.T) {
	t1 := pending{Boot: boot(), Deadline: now() + int64(window)}
	if t1.remaining() < 59*time.Second {
		t.Fatal("early timeout")
	}
	t1.Boot = "other"
	if t1.remaining() != 0 {
		t.Fatal("boot")
	}
	t1.Boot = boot()
	t1.Deadline = now()
	if t1.remaining() != 0 {
		t.Fatal("expired")
	}
	if confirm(state{Pending: &t1}, "wrong") == nil {
		t.Fatal("accepted wrong token")
	}
}

func TestSuspended(t *testing.T) {
	saved := stateDir
	stateDir = t.TempDir()
	defer func() { stateDir = saved }()
	s := state{Owner: token(16), Disabled: true, Current: version{ID: "gen-" + token(8)}}
	if e := s.save(); e != nil {
		t.Fatal(e)
	}
	for _, action := range []string{"update", "restore", "reconcile"} {
		if e := deploy(action, options{}); e != nil {
			t.Fatal(e)
		}
	}
	s.Pending = &pending{Next: version{ID: "gen-" + token(8)}}
	if e := s.save(); e != nil {
		t.Fatal(e)
	}
	for _, action := range []string{"apply", "disable", "enable", "uninstall"} {
		t.Run(action, func(t *testing.T) {
			if e := deploy(action, options{}); e == nil || !strings.Contains(e.Error(), "待确认") {
				t.Fatal(e)
			}
		})
	}
	if err := os.WriteFile(here("external"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := purgeList(); e == nil {
		t.Fatal("unexpected purge")
	}
}

func TestSetBoundaries(t *testing.T) {
	items := boundaries([]Span{span("0.0.0.1", "0.0.0.2"), span("0.0.0.8", "255.255.255.255")})
	if len(items) != 4 || !items[0].IntervalEnd || items[1].IntervalEnd || !items[2].IntervalEnd || items[2].Key[3] != 3 || items[3].IntervalEnd {
		t.Fatal(items)
	}
}
