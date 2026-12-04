# ETL pipelines

Experimental, and Enterprise. Summary: [README](../README.md#etl-pipelines).

The feature catalogue still titles it experimental: a run works, and several
things a warehouse tool would have are absent. There is no schedule and no
dependency graph — models run in the order listed. A pipeline with nothing
incremental deletes and recreates its target branch each run; one with an
incremental table keeps it ([below](#incremental-loads)). If a test fails, the
data is left there and `fox pipeline run` exits 1. The API does not return a
stored run log, and a run whose process dies can stay marked `running`.

## Sources

There is no separate connector catalogue. Extract is the import path: a
`postgres://`, `mysql://`, `mariadb://`, or `mongodb://` source, and from the
CLI a local `.sql`, `.csv`, or `.json` file. Through the API the source has to
be a connection string. A path would be read on the server, with the engine's
permissions.

## A pipeline

`shop.json`:

```json
{
  "source": "postgres://user:password@db.example/shop",
  "models": [
    {
      "name": "active_users",
      "materialized": "table",
      "sql": "SELECT id, email FROM {{ source('users') }} WHERE email IS NOT NULL"
    }
  ],
  "tests": [
    {"name": "email present", "type": "not_null", "model": "active_users", "column": "email"}
  ]
}
```

```bash
fox pipeline run shop.json --as shop-etl
```

That branch is new. Raw tables land in schema `raw` (`{{ source('users') }}`
is `raw.users`). Models land in `public` (`{{ ref('active_users') }}` is
`public.active_users`). `materialized` is `table` or `view`. Tests are
`not_null`, `unique`, `accepted_values`, `row_count_min`, and `custom` (a
query that must return zero rows). Omit `--as` and the branch is named
`pl-shop`. The console has a pipeline editor; `POST /api/pipelines` stores a
spec and `POST /api/pipelines/{id}/run` streams the log.

## Incremental loads

A table listed under `tables` with `"mode": "incremental"` is read only from
where the last run stopped, and merged by key. Postgres, MySQL/MariaDB and
MongoDB sources; not files.

```json
{
  "source": "postgres://user:password@db.example/shop",
  "keep_snapshots": 3,
  "tables": {
    "orders":  {"mode": "incremental", "watermark": "updated_at",
                "soft_delete": "deleted_at", "compare_keys": 10, "lookback": "10m"},
    "regions": {"mode": "full"}
  },
  "models": [
    {"name": "order_totals", "materialized": "incremental", "unique_key": ["id"],
     "deletes_from": "orders",
     "sql": "SELECT id, total * 2 AS doubled FROM {{ changed('orders') }}"}
  ]
}
```

- **The watermark** is a column that grows when a row changes. A run reads the
  rows whose watermark is at or after the highest one the last run read (ties
  are read again and left alone if unchanged), less `lookback` if given. The
  new watermark is saved in the same transaction as the merge, so a run that
  fails keeps the old one. For MongoDB it is kept as extended JSON.
- **The key** is the source's primary key, `_id` for a collection, or `key`.
  It must be unique and never null; a run that finds a duplicate stops. A
  table with no key is replaced whenever anything was read.
- **Deletes** are found two ways, chosen per table. `soft_delete` names a
  column that is set (not null, and not `false`/`0`) on a deleted row: that
  row is deleted here. `compare_keys: N` reads every key from the source every
  N runs and deletes the rows it no longer has; `--compare-keys` does it now.
  A table read in full deletes what the source no longer has, unless the
  source returned nothing at all.
- **Models.** `table` and `view` models are rebuilt each run. An `incremental`
  model with a `unique_key` reads `{{ changed('orders') }}` (this run's new and
  changed rows; on the first run or `--rebuild`, every row) and its rows are
  replaced by key. `deletes_from` names the table whose deleted keys it
  deletes too; `{{ deleted('orders') }}` is those keys.
- **Snapshots.** Before each run after the first the branch is snapshotted,
  and the last `keep_snapshots` (default 3, at most 20) are kept. `fox pipeline
  rollback` puts the branch back as it was before a run: its rows, its
  watermarks and its history. A rollback refuses while a branch made from a
  later snapshot exists. Blackbox anchors over the runs undone are set aside
  under `anchors/<branch>/rolled-back/`, with the entries they covered, so
  integrity still holds; an anchor already copied to an Object Lock bucket
  stays there. Each rollback is in the security log (`pipeline.rolled-back`).
- **Erasure.** A DPDP or GDPR erasure applied to the branch deletes its
  pipeline snapshots, which hold the person's rows.
- **State** lives in the branch, in schema `fox_pipeline` (runs, each table's
  watermark, counts per run); the current run's changes are in schema `changed`.

```bash
fox pipeline run shop.json --as shop-etl                 # merges what changed
fox pipeline run shop.json --as shop-etl --compare-keys  # also deletes what the source lost
fox pipeline run shop.json --as shop-etl --rebuild       # lands everything again (drops the snapshots)
fox pipeline runs shop-etl                               # each run's counts; where the next one reads from
fox pipeline rollback shop-etl --to 4 --yes              # as it was before run 4
```

Each run prints, per table and model, the rows inserted, updated, deleted and
unchanged. The console's pipeline editor sets the load modes and shows the runs
with an undo button. Through the API: `POST /api/pipelines/{id}/run?rebuild=1&compare=1`,
`GET /api/pipelines/{id}/history`, and `POST /api/pipelines/{id}/rollback`
with `{"run": N}` (409 when that run has no snapshot).

Not handled: a table added at the source arrives only with `--rebuild`, and so
does a new column (each run reads the columns the branch has). A watermark that
does not grow, such as a clock set back at the source, misses rows until the
next key comparison or rebuild; a lookback narrows that.

## See also

- [Import & migration](reference.md#import--migration) — the same sources, without the models and tests.
- [Reference](reference.md) — every command.
