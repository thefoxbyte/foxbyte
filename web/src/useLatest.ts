// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useRef } from 'react'

// useLatest numbers a component's loads, so that only the newest one's answer
// is applied: call it as a load starts, and check what it returns before
// setting anything from the answer.
//
// A page with a branch picker starts on main and asks for main's data at
// once; picking another branch asks for that branch's. Two requests are then
// in flight, and if main's is the slower it arrives last and replaces what was
// asked for, on screen and in the state every later action reads. The UI
// suite saw it as a recurring flake (realtime.spec.ts, aadhaar.spec.ts); a
// person would see another branch's tables, report or keys under the branch
// they picked.
export function useLatest() {
  const seq = useRef(0)
  return useCallback(() => {
    const mine = ++seq.current
    return () => mine === seq.current
  }, [])
}
