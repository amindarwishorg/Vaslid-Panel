// Package telemetry samples host statistics from /proc (Linux) for the
// dashboard and node health: CPU %, cores, memory, disk, network rates, uptime.
package telemetry

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Sampler keeps the previous counters to compute rates.
type Sampler struct {
	mu       sync.Mutex
	prevCPU  [2]uint64 // idle, total
	prevNet  [2]uint64 // rx, tx
	prevAt   time.Time
	last     contract.SystemStats
	DiskPath string
	Proc     string
}

// New returns a sampler reading /proc.
func New() *Sampler { return &Sampler{DiskPath: "/", Proc: "/proc"} }

func (s *Sampler) cpu() (idle, total uint64) {
	f, err := os.Open(s.Proc + "/stat")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		fs := strings.Fields(sc.Text())
		for i, v := range fs[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			total += n
			if i == 3 || i == 4 { // idle + iowait
				idle += n
			}
		}
	}
	return
}

func (s *Sampler) mem() (total, used uint64) {
	f, err := os.Open(s.Proc + "/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	vals := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 {
			n, _ := strconv.ParseUint(fs[1], 10, 64)
			vals[strings.TrimSuffix(fs[0], ":")] = n * 1024
		}
	}
	total = vals["MemTotal"]
	avail := vals["MemAvailable"]
	if total > avail {
		used = total - avail
	}
	return
}

// DefaultIface returns interfaces to exclude-or-include: we sum every
// non-loopback, non-virtual interface.
func (s *Sampler) net() (rx, tx uint64) {
	f, err := os.Open(s.Proc + "/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "lo" || strings.HasPrefix(name, "vsl") || strings.HasPrefix(name, "ppp") || strings.HasPrefix(name, "ifb") || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") {
			continue // count only physical traffic once
		}
		fs := strings.Fields(rest)
		if len(fs) >= 9 {
			r, _ := strconv.ParseUint(fs[0], 10, 64)
			t, _ := strconv.ParseUint(fs[8], 10, 64)
			rx += r
			tx += t
		}
	}
	return
}

func (s *Sampler) uptime() uint64 {
	b, err := os.ReadFile(s.Proc + "/uptime")
	if err != nil {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	return uint64(f)
}

func (s *Sampler) load() float64 {
	b, err := os.ReadFile(s.Proc + "/loadavg")
	if err != nil {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	return f
}

// Sample returns current statistics. Rates are computed against the
// previous call; call it periodically (e.g. every 5 s).
func (s *Sampler) Sample() contract.SystemStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	st := contract.SystemStats{CPUCores: runtime.NumCPU(), UptimeSec: s.uptime(), Load1: s.load()}
	idle, total := s.cpu()
	if s.prevCPU[1] > 0 && total > s.prevCPU[1] {
		dt := float64(total - s.prevCPU[1])
		di := float64(idle - s.prevCPU[0])
		st.CPUPercent = float64(int((1-di/dt)*1000)) / 10
	} else {
		st.CPUPercent = s.last.CPUPercent
	}
	s.prevCPU = [2]uint64{idle, total}
	st.MemTotal, st.MemUsed = s.mem()
	var fs syscall.Statfs_t
	if syscall.Statfs(s.DiskPath, &fs) == nil {
		st.DiskTotal = fs.Blocks * uint64(fs.Bsize)
		st.DiskUsed = (fs.Blocks - fs.Bfree) * uint64(fs.Bsize)
	}
	rx, tx := s.net()
	if !s.prevAt.IsZero() {
		sec := now.Sub(s.prevAt).Seconds()
		if sec > 0 && rx >= s.prevNet[0] && tx >= s.prevNet[1] {
			st.NetRxRate = uint64(float64(rx-s.prevNet[0]) / sec)
			st.NetTxRate = uint64(float64(tx-s.prevNet[1]) / sec)
		}
	}
	s.prevNet, s.prevAt = [2]uint64{rx, tx}, now
	s.last = st
	return st
}

// Last returns the most recent sample without resampling.
func (s *Sampler) Last() contract.SystemStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}
