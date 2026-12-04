// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"log"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/safego"
)

// The change data capture sweep (point 2.3): a slot holds the source's WAL
// until it is read, so one whose pipeline stops running fills the source's
// disk — someone's production database. Every setup's slot is looked at on a
// schedule, whether or not its pipeline runs, and FoxByte drops its own slot
// once it keeps more WAL than its limit, has gone unread longer than its
// limit, or the source invalidated it. The next run makes it again and reads
// its tables in full. This is in every edition: a setup made under a licence
// that has since lapsed must still not fill the source's disk.

// CDCStatus is one setup as the sweep found it.
type CDCStatus struct {
	auth.CDCSetup
	Slot    CDCSlot `json:"slot_state"`
	Error   string  `json:"error,omitempty"`       // the source could not be asked
	Dropped string  `json:"dropped_now,omitempty"` // why this sweep dropped it
	Warning string  `json:"warning,omitempty"`     // over half its WAL limit
	IdleFor string  `json:"idle_for"`
}

// overLimit says why a slot should go, or "".
func overLimit(c auth.CDCSetup, s CDCSlot, now time.Time) string {
	switch {
	case s.Lost:
		return "the source invalidated it (its max_slot_wal_keep_size)"
	case c.MaxWAL > 0 && s.RetainedWAL > c.MaxWAL:
		return fmt.Sprintf("it kept %s of the source's WAL, over its limit of %s", HumanSize(s.RetainedWAL), HumanSize(c.MaxWAL))
	case c.MaxIdle > 0 && now.Sub(time.Unix(c.LastRead, 0)) > c.MaxIdle:
		return fmt.Sprintf("no run read it for %s, over its limit of %s", now.Sub(time.Unix(c.LastRead, 0)).Round(time.Minute), c.MaxIdle)
	}
	return ""
}

// SweepCDC looks at every setup's slot and, with drop set, drops those past
// their limits (a slot a run is reading is left for the next sweep).
func SweepCDC(s *auth.Store, drop bool) ([]CDCStatus, error) {
	setups, err := s.CDCs()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []CDCStatus
	for _, c := range setups {
		out = append(out, cdcStatusOf(s, c, now, drop))
	}
	return out, nil
}

// CDCStatusOf is one branch's setup as the sweep would find it, without
// dropping anything.
func CDCStatusOf(s *auth.Store, branchName string) (CDCStatus, error) {
	c, err := s.CDC(branchName)
	if err != nil {
		return CDCStatus{}, err
	}
	return cdcStatusOf(s, c, time.Now(), false), nil
}

func cdcStatusOf(s *auth.Store, c auth.CDCSetup, now time.Time, drop bool) CDCStatus {
	st := CDCStatus{CDCSetup: c, IdleFor: now.Sub(time.Unix(c.LastRead, 0)).Round(time.Minute).String()}
	src, err := s.CDCSource(c.Branch)
	if err == nil {
		st.Slot, err = CDCSlotState(src, c.Slot)
	}
	if err != nil {
		st.Error = err.Error()
		return st
	}
	if !st.Slot.Exists {
		return st
	}
	why := overLimit(c, st.Slot, now)
	switch {
	case why != "" && drop && !st.Slot.Active:
		if err := DropCDCSlot(src, c.Slot); err != nil {
			st.Error = err.Error()
			return st
		}
		st.Dropped, st.Slot.Exists = why, false
		_ = s.CDCDropped(c.Branch, why)
		s.Audit(auth.EvPipelineCDCSlotDropped, brand.CLI, c.Branch, "",
			fmt.Sprintf("slot %s dropped on the source: %s; the next run reads its cdc tables in full", c.Slot, why))
	case why != "":
		st.Warning = "past its limit, so the next sweep drops it: " + why
	case c.MaxWAL > 0 && st.Slot.RetainedWAL > c.MaxWAL/2:
		st.Warning = fmt.Sprintf("it keeps %s of the source's WAL, over half its limit of %s", HumanSize(st.Slot.RetainedWAL), HumanSize(c.MaxWAL))
	}
	return st
}

// cdcSweepEvery is FOX_PIPELINE_CDC_SWEEP: how often the control plane looks
// (default 10m, at least 1m; "off" turns it off).
func cdcSweepEvery() time.Duration {
	v := brand.Getenv("PIPELINE_CDC_SWEEP")
	switch v {
	case "off", "0", "false", "no":
		return 0
	}
	if d, err := time.ParseDuration(v); err == nil && d >= time.Minute {
		return d
	}
	return 10 * time.Minute
}

// StartCDCSweep runs the sweep in the control plane.
func StartCDCSweep(s *auth.Store) {
	every := cdcSweepEvery()
	if s == nil || every == 0 {
		return
	}
	go func() {
		time.Sleep(time.Minute)
		for {
			safego.Run("pipeline cdc sweep", func() {
				res, err := SweepCDC(s, true)
				if err != nil {
					log.Printf("pipeline cdc sweep: %v", err)
				}
				for _, r := range res {
					if r.Dropped != "" {
						log.Printf("pipeline cdc sweep: dropped %s's slot: %s", r.Branch, r.Dropped)
					}
				}
			})
			time.Sleep(every)
		}
	}()
}
