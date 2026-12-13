package main

import (
	"context"
	"strings"
	"testing"
)

func TestOffset(t *testing.T) {
	o, u := estimateOffset(1000000000, 1200000000, 1110000000)
	if o != 10 || u != 100 {
		t.Fatal(o, u)
	}
}
func TestTarget(t *testing.T) {
	if validTarget("-oProxyCommand=x") || !validTarget("admin@192.0.2.1") {
		t.Fatal("target validation")
	}
}
func TestMissing(t *testing.T) {
	s := (&Comparator{3}).Compare([]HostProbe{{Reachable: true, Target: "test"}})
	if s.TimezoneConsistent || s.ClockSkewWithinThreshold {
		t.Fatal(s)
	}
}
func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := inspectTargets(ctx, []string{"localhost", "other"}, 1, 0, &HostInspector{&RemoteExecutor{ConnectTimeout: 1}}, nil)
	if len(p) != 2 {
		t.Fatal(p)
	}
}
func TestBound(t *testing.T) {
	var b limitedBuffer
	n, _ := b.Write([]byte(strings.Repeat("x", 300000)))
	if n != 300000 || b.Len() != 256*1024 || !b.truncated {
		t.Fatal(n, b.Len())
	}
}
