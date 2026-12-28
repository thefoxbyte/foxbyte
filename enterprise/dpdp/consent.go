//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package dpdp

import (
	"context"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// A consent's withdrawal on one branch (review follow-up A3).
//
// The person's rows are found as a restriction finds them (personOn: by the
// values, in confirmed places, along foreign keys), and only those in the
// tables the withdrawal names are kept. Where a table's entry names a consent
// column and consent IDs were given, only the person's rows holding one of
// them are: the IDs narrow the person's rows, never widen them, so an ID
// alone cannot restrict somebody else's. The restriction itself is 16.3's:
// bb.restricted_rows and the FORCEd restrictive policy.

func init() {
	branch.SetConsentEngine(branch.ConsentEngine{RestrictIn: restrictInOn, Show: consentShowOn})
}

// matchedKeys is the person's rows of each table the withdrawal names, by key.
func matchedKeys(ctx context.Context, tx pgx.Tx, st *state, tables []branch.ConsentMatch) (map[string][]string, map[string]*relInfo, []string, error) {
	want := map[string]branch.ConsentMatch{}
	for _, m := range tables {
		want[m.Table] = m
	}
	keys := map[string][]string{}
	rels := map[string]*relInfo{}
	var skipped []string
	for _, k := range st.order {
		m, ok := want[k.String()]
		t := st.tables[k]
		if !ok || len(t.order) == 0 {
			continue
		}
		if len(t.rel.keyCols) == 0 {
			skipped = append(skipped, k.String())
			continue
		}
		var ks []string
		for _, id := range t.order {
			if r := t.rows[id]; r.key != "" {
				ks = append(ks, r.key)
			}
		}
		if len(ks) == 0 {
			continue
		}
		if m.ConsentColumn != "" && len(m.ConsentIDs) > 0 {
			rows, err := tx.Query(ctx, `SELECT `+keyOf(t.rel.keyCols)+` FROM `+t.rel.rel+
				` WHERE `+keyOf(t.rel.keyCols)+` = ANY($1) AND `+branch.QuoteIdent(m.ConsentColumn)+`::text = ANY($2)`, ks, m.ConsentIDs)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s: %w", k, err)
			}
			ks = ks[:0]
			for rows.Next() {
				var key string
				if err := rows.Scan(&key); err != nil {
					rows.Close()
					return nil, nil, nil, err
				}
				ks = append(ks, key)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, nil, nil, err
			}
		}
		if len(ks) > 0 {
			keys[k.String()], rels[k.String()] = ks, t.rel
		}
	}
	return keys, rels, skipped, nil
}

func restrictInOn(name, uid string, values []branch.ErasureValue, tables []branch.ConsentMatch, actor string) (branch.PrivacyBranch, error) {
	pb := branch.PrivacyBranch{Branch: name, Tables: []string{}}
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return pb, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return pb, err
	}
	defer tx.Rollback(context.Background())
	st, err := personOn(ctx, tx, name, values, actor)
	if err != nil {
		return pb, err
	}
	keys, rels, skipped, err := matchedKeys(ctx, tx, st, tables)
	if err != nil {
		return pb, err
	}
	pb.Skipped = skipped
	for rel, ks := range keys {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.restricted_rows (uid, rel, key) SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING`,
			uid, rel, ks); err != nil {
			return pb, err
		}
		if err := guard(ctx, tx, rels[rel]); err != nil {
			return pb, fmt.Errorf("%s: %w", rel, err)
		}
		pb.Rows += len(ks)
		pb.Tables = append(pb.Tables, rel)
		if pb.Keys == nil {
			pb.Keys = branch.ErasureSeed{}
		}
		pb.Keys[rel] = ks
	}
	sort.Strings(pb.Tables)
	return pb, tx.Commit(ctx)
}

func consentShowOn(name string, values []branch.ErasureValue, tables []branch.ConsentMatch) ([]branch.ConsentRows, error) {
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	st, err := personOn(ctx, tx, name, values, "")
	if err != nil {
		return nil, err
	}
	// Every row of the person's in those tables: no consent ID narrows a proof.
	plain := make([]branch.ConsentMatch, len(tables))
	col := map[string]string{}
	for i, m := range tables {
		plain[i] = branch.ConsentMatch{Table: m.Table}
		col[m.Table] = m.ConsentColumn
	}
	keys, rels, _, err := matchedKeys(ctx, tx, st, plain)
	if err != nil {
		return nil, err
	}
	out := []branch.ConsentRows{}
	for _, m := range tables {
		ks := keys[m.Table]
		cr := branch.ConsentRows{Table: m.Table, Rows: len(ks), ConsentColumn: col[m.Table]}
		if c := col[m.Table]; c != "" && len(ks) > 0 {
			r := rels[m.Table]
			rows, err := tx.Query(ctx, `SELECT coalesce(`+branch.QuoteIdent(c)+`::text, ''), count(*) FROM `+r.rel+
				` WHERE `+keyOf(r.keyCols)+` = ANY($1) GROUP BY 1 ORDER BY 1`, ks)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", m.Table, err)
			}
			cr.IDs = map[string]int{}
			for rows.Next() {
				var id string
				var n int
				if err := rows.Scan(&id, &n); err != nil {
					rows.Close()
					return nil, err
				}
				cr.IDs[id] = n
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
		}
		out = append(out, cr)
	}
	return out, nil
}
