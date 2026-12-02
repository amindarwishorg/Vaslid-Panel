package agent

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Journal durably stores usage batches until the panel acknowledges them,
// plus counter baselines so an agent restart neither loses nor repeats usage.
type Journal struct {
	path    string
	mu      sync.Mutex
	changed map[int64]time.Time // when each counter last grew (not persisted)
	Epoch   string              `json:"epoch"`
	NextSeq int64               `json:"next_seq"`
	Batches []JournalBatch      `json:"batches"`
	Base    map[string][2]int64 `json:"base"`
	// Cum is each user's cumulative raw bytes recorded in this epoch; it is
	// written in the same atomic save as the batches, so it never drifts
	// from what the panel is charged.
	Cum map[int64]int64 `json:"cum,omitempty"`
	// Acked is the highest sequence a panel acknowledged in this epoch.
	Acked int64 `json:"acked,omitempty"`
	// ByteLimits / SpeedAlloc are the panel's last policy (see Policy).
	ByteLimits map[int64]int64 `json:"byte_limits,omitempty"`
	SpeedAlloc map[int64]int   `json:"speed_alloc,omitempty"`
}

// JournalBatch is a batch plus whether it was ever handed to the panel.
// Only never-sent batches may be merged (merging a sent batch could double
// count or lose data, depending on whether the panel applied it).
type JournalBatch struct {
	contract.UsageBatch
	Sent bool `json:"sent"`
}

// MaxPendingBatches bounds the journal while the panel is unreachable.
const MaxPendingBatches = 120

// OpenJournal loads or creates the journal.
func OpenJournal(path string) (*Journal, error) {
	j := &Journal{path: path, Base: map[string][2]int64{}}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, j); err != nil {
			// A corrupt journal is replaced; the new epoch tells the panel the
			// sequence restarted.
			j = &Journal{path: path, Base: map[string][2]int64{}}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if j.Epoch == "" {
		j.Epoch = auth.RandomAlnum(16)
		j.NextSeq = 1
	}
	if j.Base == nil {
		j.Base = map[string][2]int64{}
	}
	if j.Cum == nil {
		j.Cum = map[int64]int64{}
	}
	if j.ByteLimits == nil {
		j.ByteLimits = map[int64]int64{}
	}
	if j.SpeedAlloc == nil {
		j.SpeedAlloc = map[int64]int{}
	}
	return j, j.saveLocked()
}

func (j *Journal) saveLocked() error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	_, err = writeFileAtomic(j.path, b, 0o600)
	return err
}

// Record appends deltas as a new batch (or merges into the newest unsent one
// when the journal is full) and persists it before returning.
func (j *Journal) Record(entries []contract.UsageEntry, base map[string][2]int64, now time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := make(map[string][2]int64, len(base))
	for k, v := range base {
		cp[k] = v
	}
	j.Base = cp
	if j.changed == nil {
		j.changed = map[int64]time.Time{}
	}
	for _, e := range entries {
		if e.Up > 0 {
			j.Cum[e.UserID] += e.Up
		}
		if e.Down > 0 {
			j.Cum[e.UserID] += e.Down
		}
		if e.Up > 0 || e.Down > 0 {
			j.changed[e.UserID] = now
		}
	}
	if len(entries) == 0 {
		return j.saveLocked() // baselines may have changed
	}
	if n := len(j.Batches); n >= MaxPendingBatches && !j.Batches[n-1].Sent {
		last := &j.Batches[n-1]
		idx := map[[2]any]int{}
		for i, e := range last.Entries {
			idx[[2]any{e.UserID, e.Protocol}] = i
		}
		for _, e := range entries {
			if i, ok := idx[[2]any{e.UserID, e.Protocol}]; ok {
				last.Entries[i].Up += e.Up
				last.Entries[i].Down += e.Down
			} else {
				last.Entries = append(last.Entries, e)
			}
		}
		last.At = now.Unix()
		return j.saveLocked()
	}
	j.Batches = append(j.Batches, JournalBatch{UsageBatch: contract.UsageBatch{Seq: j.NextSeq, At: now.Unix(), Entries: entries}})
	j.NextSeq++
	return j.saveLocked()
}

// Pending marks all batches as sent and returns them, after dropping those
// acknowledged (seq <= ack).
func (j *Journal) Pending(ack int64, ackEpoch string) (string, []contract.UsageBatch, error) {
	epoch, out, _, _, _, err := j.PendingGap(ack, ackEpoch)
	return epoch, out, err
}

// PendingGap is Pending plus the restore gap: the highest sequence ever
// acknowledged and, when ack is below it (a panel restored from an older
// backup), every user's cumulative counter from the same snapshot.
func (j *Journal) PendingGap(ack int64, ackEpoch string) (string, []contract.UsageBatch, int64, map[int64]int64, map[int64]int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if ackEpoch != j.Epoch {
		ack = 0
	}
	var gap map[int64]int64
	if ackEpoch == j.Epoch && ack < j.Acked {
		gap = make(map[int64]int64, len(j.Cum))
		for k, v := range j.Cum {
			gap[k] = v
		}
	}
	if ack > j.Acked {
		j.Acked = ack
	}
	acked := j.Acked
	kept := j.Batches[:0]
	for _, b := range j.Batches {
		if b.Seq > ack {
			kept = append(kept, b)
		}
	}
	j.Batches = kept
	out := make([]contract.UsageBatch, 0, len(j.Batches))
	for i := range j.Batches {
		j.Batches[i].Sent = true
		out = append(out, j.Batches[i].UsageBatch)
	}
	// Cum covers exactly the recorded batches (updated in the same save),
	// so for the users of the returned batches it is their counter through
	// the last of them
	var batchCum map[int64]int64
	for _, b := range out {
		for _, e := range b.Entries {
			if batchCum == nil {
				batchCum = map[int64]int64{}
			}
			batchCum[e.UserID] = j.Cum[e.UserID]
		}
	}
	return j.Epoch, out, acked, gap, batchCum, j.saveLocked()
}

// Baseline returns a copy of the persisted counter baselines.
func (j *Journal) Baseline() map[string][2]int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := make(map[string][2]int64, len(j.Base))
	for k, v := range j.Base {
		cp[k] = v
	}
	return cp
}

// CumSnapshot returns the cumulative counters and the byte ceilings.
func (j *Journal) CumSnapshot() (string, map[int64]int64, map[int64]int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	cum := make(map[int64]int64, len(j.Cum))
	for k, v := range j.Cum {
		cum[k] = v
	}
	lim := make(map[int64]int64, len(j.ByteLimits))
	for k, v := range j.ByteLimits {
		lim[k] = v
	}
	return j.Epoch, cum, lim
}

// SpeedAllocations returns the panel's shared speed shares.
func (j *Journal) SpeedAllocations() map[int64]int {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make(map[int64]int, len(j.SpeedAlloc))
	for k, v := range j.SpeedAlloc {
		out[k] = v
	}
	return out
}

// ApplyPolicy stores a policy update. Byte ceilings for another journal
// epoch are ignored (they refer to counters this journal no longer has).
// It reports whether byte ceilings or speed shares changed.
func (j *Journal) ApplyPolicy(p contract.Policy) (bytesChanged, speedChanged bool, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if p.Epoch == j.Epoch {
		if p.Full {
			bytesChanged = len(j.ByteLimits) != len(p.ByteLimits)
			for k, v := range p.ByteLimits {
				if j.ByteLimits[k] != v {
					bytesChanged = true
				}
			}
			j.ByteLimits = map[int64]int64{}
		}
		for k, v := range p.ByteLimits {
			if old, ok := j.ByteLimits[k]; !ok || old != v {
				bytesChanged = true
			}
			j.ByteLimits[k] = v
		}
		for _, k := range p.Remove {
			if _, ok := j.ByteLimits[k]; ok {
				delete(j.ByteLimits, k)
				bytesChanged = true
			}
		}
	}
	if p.Full {
		speedChanged = len(j.SpeedAlloc) != len(p.SpeedMbps)
		j.SpeedAlloc = map[int64]int{}
	}
	for k, v := range p.SpeedMbps {
		if j.SpeedAlloc[k] != v {
			speedChanged = true
		}
		j.SpeedAlloc[k] = v
	}
	for _, k := range p.SpeedRemove {
		if _, ok := j.SpeedAlloc[k]; ok {
			delete(j.SpeedAlloc, k)
			speedChanged = true
		}
	}
	return bytesChanged, speedChanged, j.saveLocked()
}

// ChangedSince reports, per user, whether its counter grew after t (in
// memory: after a restart every counter counts as unchanged).
func (j *Journal) ChangedSince(t time.Time) map[int64]bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := map[int64]bool{}
	for uid, at := range j.changed {
		if at.After(t) {
			out[uid] = true
		}
	}
	return out
}
