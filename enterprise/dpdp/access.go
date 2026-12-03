//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package dpdp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/thefoxbyte/foxbyte/enterprise/schema"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// A person's right of access and to portability (point 16.2): the erasure
// finder's search, read-only, then each of the person's rows read whole, in
// the same snapshot. Nothing is changed and nothing is kept.

func init() { branch.SetAccess(accessFind, accessCount) }

func accessFind(name string, values []branch.ErasureValue, actor string) (branch.AccessExport, error) {
	x := branch.AccessExport{Branch: name, Made: time.Now().UTC(), By: actor, Tables: []branch.AccessTable{}}
	ms, refs, err := valuesOf(values, false)
	if err != nil {
		return x, err
	}
	x.Refs = refs
	if err := schema.EnsureDPDP(name); err != nil {
		return x, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), eraseTimeout)
	defer cancel()
	conn, err := branch.OpenSuper(ctx, name)
	if err != nil {
		return x, err
	}
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return x, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '5min'"); err != nil {
		return x, err
	}
	plan, _, st, _, err := build(ctx, tx, name, ms, refs, nil, actor, false, nil, nil, buildOpts{})
	if err != nil {
		return x, err
	}
	x.Mentions = plan.Mentions
	names, err := relNames(ctx, tx, st)
	if err != nil {
		return x, err
	}
	planned := map[string]branch.ErasureTable{}
	for _, t := range plan.Tables {
		planned[t.Schema+"."+t.Table] = t
	}
	for _, k := range st.order {
		t := st.tables[k]
		if len(t.order) == 0 {
			continue
		}
		at := branch.AccessTable{Schema: k.schema, Table: k.table, Depth: t.depth, Why: t.why, Rows: []map[string]any{}}
		if p, ok := planned[k.String()]; ok {
			at.Entry, at.Why, at.Depth = p.Entry, p.Why, p.Depth
		}
		for oid, ctids := range byOID(t.order) {
			rows, err := tx.Query(ctx, "SELECT row_to_json(x)::text FROM "+names[oid]+" x WHERE x.ctid = ANY($1::tid[])", ctids)
			if err != nil {
				return x, readErr(err)
			}
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					rows.Close()
					return x, err
				}
				var m map[string]any
				if err := json.Unmarshal([]byte(s), &m); err != nil {
					rows.Close()
					return x, err
				}
				at.Rows = append(at.Rows, m)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return x, readErr(err)
			}
		}
		x.Rows += len(at.Rows)
		x.Tables = append(x.Tables, at)
	}
	return x, nil
}

// accessCount is how many of the person's rows a branch holds, and how many
// others' text mentions them.
func accessCount(name string, values []branch.ErasureValue, actor string) (int, int, error) {
	plan, _, _, err := erasurePlan(name, values, nil, actor, nil, nil)
	if err != nil {
		return 0, 0, err
	}
	text, _ := branch.MentionRows(plan.Mentions)
	n := 0
	for _, t := range plan.Tables {
		if t.Action != branch.ErasureActReferral {
			n += t.Rows
		}
	}
	return n, text, nil
}
