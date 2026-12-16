//go:build linux

package runtime

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// pidSampler observes the size of the sandboxed process tree (the root process and every descendant, including the sandbox wrappers) by sampling /proc.
// The count is a lower bound of the true peak (a process that lives for less than one interval can be missed); the enforcement of the limit is
// RLIMIT_NPROC, this is the observation that lets an independent verifier see how close a run came to it.
type pidSampler struct {
	root int
	peak atomic.Int64
	stop chan struct{}
	done chan struct{}
}

func startPIDSampler(root int) *pidSampler {
	s := &pidSampler{root: root, stop: make(chan struct{}), done: make(chan struct{})}
	go s.loop()
	return s
}

// Stop ends the sampling and returns the highest process count seen.
func (s *pidSampler) Stop() int64 {
	close(s.stop)
	<-s.done
	return s.peak.Load()
}

func (s *pidSampler) loop() {
	defer close(s.done)
	t := time.NewTicker(2 * time.Millisecond)
	defer t.Stop()
	for {
		if n := treeSize(s.root); n > s.peak.Load() {
			s.peak.Store(n)
		}
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
	}
}

// treeSize counts root and its descendants from /proc/<pid>/stat (field 4 is the parent pid; the command name in field 2 may contain spaces and
// parentheses, so the parent is read after the LAST ')').
func treeSize(root int) int64 {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	parent := map[int]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		i := strings.LastIndexByte(string(b), ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(b)[i+1:])
		if len(f) < 2 {
			continue
		}
		pp, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		parent[pid] = pp
	}
	if _, ok := parent[root]; !ok {
		return 0
	}
	n := int64(1)
	in := map[int]bool{root: true}
	for changed := true; changed; {
		changed = false
		for pid, pp := range parent {
			if !in[pid] && in[pp] {
				in[pid] = true
				n++
				changed = true
			}
		}
	}
	return n
}
