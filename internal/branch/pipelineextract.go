// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/safego"
)

// Reading a source table again, for an incremental pipeline (point 2.2). The
// first run lands a source as an import does; every run after it reads only
// the rows changed since the last one, by a column of the source's own (its
// watermark), or every key, to find what was deleted. What is read goes
// straight into one psql session on the branch, as the run's account, inside
// a transaction the engine opens and closes: the rows are staged, merged and
// the watermark moved in it, or none of that happens.

// PipelineRead is one read of a source table or collection.
type PipelineRead struct {
	Table   string           // the source's table or collection, as it landed
	Columns []PipelineColumn // what to read, in the stage's order
	Since   *PipelineSince   // nil: every row
	// Watermark is the column whose highest value read is returned, for a
	// source whose rows never pass through SQL first (MongoDB).
	Watermark string
	KeysOnly  bool // Columns are the key: a key comparison
}

// PipelineColumn is a column of the branch's copy, with its type there.
type PipelineColumn struct {
	Name string `json:"name"`
	Type string `json:"type"` // format_type
}

// PipelineSince is the rows a read starts from: the watermark column at or
// after From (ties are read again, and merging them again changes nothing),
// less Lookback for a timestamp, for rows committed late with an earlier one.
type PipelineSince struct {
	Column   string
	Type     string // the column's type in the branch
	From     string // as the branch printed it; for MongoDB, extended JSON {"v": …}
	Lookback time.Duration
}

// PipelineSourceKind is postgres, mysql or mongodb; "" for anything else.
func PipelineSourceKind(src string) string {
	switch {
	case isPostgresDSN(src):
		return "postgres"
	case hasScheme(src, "mysql", "mariadb"):
		return "mysql"
	case hasScheme(src, "mongodb", "mongodb+srv"):
		return "mongodb"
	}
	return ""
}

// wmMarker starts the line a MongoDB read ends with: the highest watermark it
// saw. A unit separator first, which JSON.stringify never begins a line with.
const wmMarker = "\x1fFOXWM "

// StagePipelineRows runs one psql session on target as a: before (which opens
// the transaction and makes pg_temp.<stage>), then the source's rows into the
// stage, then after(watermark) and COMMIT. A read that fails sends ROLLBACK
// instead. It returns what psql printed (the engine's counts) and, for
// MongoDB, the highest watermark read as extended JSON.
func StagePipelineRows(source string, a As, target string, r PipelineRead, stage, before string, after func(watermark string) string) (string, string, error) {
	kind := PipelineSourceKind(source)
	if kind == "" {
		return "", "", fmt.Errorf("a pipeline reads again only from postgres://, mysql:// or mongodb:// sources")
	}
	if len(r.Columns) == 0 {
		return "", "", fmt.Errorf("%s: no columns to read", r.Table)
	}
	src, err := readCommand(kind, source, a, target, r)
	if err != nil {
		return "", "", err
	}
	srcOut, err := src.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	var srcErr bytes.Buffer
	src.Stderr = &srcErr
	if err := src.Start(); err != nil {
		return "", "", err
	}

	pr, pw := io.Pipe()
	watermark := make(chan string, 1)
	readErr := make(chan error, 1)
	go func() {
		defer pw.Close()
		defer safego.Catch("pipeline: staging rows", func(err error) { pw.CloseWithError(err); readErr <- err })
		w := bufio.NewWriterSize(pw, 1<<16)
		fmt.Fprintln(w, before)
		wm, rerr := stageData(w, kind, srcOut, r, stage)
		if werr := src.Wait(); rerr == nil && werr != nil {
			rerr = fmt.Errorf("reading %s from the source: %v: %s", r.Table, werr, lastLines(srcErr.String(), 3))
		}
		if rerr != nil {
			fmt.Fprintln(w, "ROLLBACK;")
		} else {
			fmt.Fprintln(w, after(wm))
			fmt.Fprintln(w, "COMMIT;")
		}
		w.Flush()
		watermark <- wm
		readErr <- rerr
	}()

	args := []string{"docker", "exec", "-i", "-e", pgImportOptions, container(target),
		"psql", "-X", "-q", "-tA", "-U", a.psqlRole(), "-d", pgDatabase, "-v", "ON_ERROR_STOP=1"}
	cmd := exec.Command("sudo", sudoArgs(args)...)
	cmd.Stdin = a.restricted(pr)
	var out, perr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &perr
	runErr := cmd.Run()
	pr.Close() // if psql stopped early, the writer's next write fails instead of blocking
	if runErr != nil && src.Process != nil {
		_ = src.Process.Kill()
	}
	rErr := <-readErr
	wm := <-watermark
	if runErr != nil {
		return out.String(), "", explainAs(a, fmt.Errorf("%s: %v: %s", r.Table, runErr, lastLines(perr.String(), 4)))
	}
	if rErr != nil {
		return out.String(), "", rErr
	}
	return out.String(), wm, nil
}

// readCommand is the command that prints a table's rows: COPY text for
// Postgres, mysqldump's INSERTs (or tab-separated keys) for MySQL, a JSON
// document a line for MongoDB.
func readCommand(kind, source string, a As, target string, r PipelineRead) (*exec.Cmd, error) {
	switch kind {
	case "postgres":
		q := pgReadSQL(r)
		args := append([]string{"docker", "exec"}, noAmbientPasswordEnv...)
		args = append(args, container(target), "psql", noAmbientPassword(source), "-X", "-q", "-v", "ON_ERROR_STOP=1",
			"-c", "COPY ("+q+") TO STDOUT")
		return exec.Command("sudo", sudoArgs(args)...), nil
	case "mysql":
		c := parseMyDSN(source)
		c.addHosts = a.addHosts()
		if c.db == "" {
			return nil, fmt.Errorf("the MySQL connection string must include a database name (…/dbname)")
		}
		if r.KeysOnly {
			return exec.Command("sudo", sudoArgs(myArgs(c, "mysql", "-N", "-B", "-D", c.db, "-e", myKeysSQL(r)))...), nil
		}
		args := append([]string{"docker", "run", "--rm", "--network", network}, c.addHosts...)
		args = append(args, mysqlImage, "mysqldump", "-h", c.host, "-P", c.port, "-u", c.user)
		if c.pass != "" {
			args = append(args, "-p"+c.pass)
		}
		args = append(args, "--no-create-info", "--compatible=ansi", "--skip-extended-insert", "--no-tablespaces",
			"--skip-comments", "--skip-set-charset", "--default-character-set=utf8mb4", "--single-transaction")
		if w := myWhere(r.Since); w != "" {
			args = append(args, "--where="+w)
		}
		args = append(args, c.db, r.Table)
		return exec.Command("sudo", sudoArgs(args)...), nil
	case "mongodb":
		return exec.Command("sudo", sudoArgs(mongoArgs(source, a, mongoReadJS(r)))...), nil
	}
	return nil, fmt.Errorf("unsupported source")
}

// pgReadSQL is the SELECT a Postgres source is read with.
func pgReadSQL(r PipelineRead) string {
	cols := make([]string, len(r.Columns))
	for i, c := range r.Columns {
		cols[i] = sqlIdent(c.Name)
	}
	q := "SELECT " + strings.Join(cols, ", ") + " FROM public." + sqlIdent(r.Table)
	if s := r.Since; s != nil {
		from := sqlQuote(s.From) + "::" + s.Type
		if s.Lookback > 0 {
			from = "(" + from + " - interval '" + strconv.FormatInt(int64(s.Lookback/time.Second), 10) + " seconds')"
		}
		q += " WHERE " + sqlIdent(s.Column) + " >= " + from
	}
	return q
}

// myIdent quotes a MySQL identifier.
func myIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

// myQuote is a MySQL string literal: backslashes are escapes there.
func myQuote(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", "''") + "'"
}

func myWhere(s *PipelineSince) string {
	if s == nil {
		return ""
	}
	from := myQuote(s.From)
	if s.Lookback > 0 {
		from = "DATE_SUB(" + from + ", INTERVAL " + strconv.FormatInt(int64(s.Lookback/time.Second), 10) + " SECOND)"
	}
	return myIdent(s.Column) + " >= " + from
}

func myKeysSQL(r PipelineRead) string {
	cols := make([]string, len(r.Columns))
	for i, c := range r.Columns {
		cols[i] = myIdent(c.Name)
	}
	return "SELECT " + strings.Join(cols, ", ") + " FROM " + myIdent(r.Table)
}

// mongoReadJS prints a collection's documents changed since a watermark, or
// their ids alone, then the highest watermark it read.
func mongoReadJS(r PipelineRead) string {
	var b strings.Builder
	b.WriteString(mongoCleanJS)
	b.WriteString(`function get(d,p){return p.split('.').reduce(function(o,k){return o==null?o:o[k]},d)}`)
	b.WriteString(`function cmp(v){return (v&&v._bsontype==='ObjectId')?v.toHexString():v}`)
	b.WriteString(`function esc(s){return String(s).replace(/\\/g,'\\\\').replace(/\t/g,'\\t').replace(/\n/g,'\\n').replace(/\r/g,'\\r')}`)
	b.WriteString("var q={};")
	if s := r.Since; s != nil {
		fmt.Fprintf(&b, "var w=EJSON.parse(%s).v;", jsStr(s.From))
		if s.Lookback > 0 {
			fmt.Fprintf(&b, "if(w instanceof Date)w=new Date(w.getTime()-%d);", s.Lookback.Milliseconds())
		}
		fmt.Fprintf(&b, "q[%s]={$gte:w};", jsStr(s.Column))
	}
	fmt.Fprintf(&b, "var f=%s,m;", jsStr(r.Watermark))
	if r.KeysOnly {
		fmt.Fprintf(&b, "db.getCollection(%s).find(q,{_id:1}).forEach(function(d){print(esc(clean(d._id)))});", jsStr(r.Table))
	} else {
		fmt.Fprintf(&b, "db.getCollection(%s).find(q).forEach(function(d){"+
			"if(f){var v=get(d,f);if(v!=null&&(m===undefined||cmp(v)>cmp(m)))m=v}"+
			"print(JSON.stringify(clean(d)))});", jsStr(r.Table))
	}
	fmt.Fprintf(&b, "if(m!==undefined)print(%s+EJSON.stringify({v:m},{relaxed:false}));", jsStr(wmMarker))
	return b.String()
}

// stageData writes the rows from src into the session as statements that load
// pg_temp.<stage>, and returns the highest watermark read for MongoDB.
func stageData(w *bufio.Writer, kind string, src io.Reader, r PipelineRead, stage string) (string, error) {
	qstage := "pg_temp." + sqlIdent(stage)
	cols := make([]string, len(r.Columns))
	for i, c := range r.Columns {
		cols[i] = sqlIdent(c.Name)
	}
	br := bufio.NewReaderSize(src, 1<<20)
	copyIn := func() error {
		fmt.Fprintf(w, "COPY %s (%s) FROM STDIN;\n", qstage, strings.Join(cols, ", "))
		if _, err := io.Copy(w, br); err != nil {
			return err
		}
		_, err := w.WriteString("\\.\n")
		return err
	}
	switch {
	case kind == "postgres", kind == "mysql" && r.KeysOnly:
		return "", copyIn()
	case kind == "mysql":
		// mysqldump's INSERTs, retargeted at the stage, with MySQL's escaping
		// on for them alone.
		prefix := `INSERT INTO "` + strings.ReplaceAll(r.Table, `"`, `""`) + `" VALUES `
		fmt.Fprintln(w, "SET standard_conforming_strings=off; SET backslash_quote=on;")
		for {
			line, err := br.ReadString('\n')
			if strings.HasPrefix(line, "INSERT INTO ") {
				if !strings.HasPrefix(line, prefix) {
					return "", fmt.Errorf("%s: an unexpected line from mysqldump", r.Table)
				}
				w.WriteString("INSERT INTO " + qstage + " VALUES " + strings.TrimPrefix(line, prefix))
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", err
			}
		}
		fmt.Fprintln(w, "SET standard_conforming_strings=on; SET backslash_quote=safe_encoding;")
		return "", nil
	case kind == "mongodb" && r.KeysOnly:
		return "", copyIn()
	case kind == "mongodb":
		docs := "pg_temp." + sqlIdent(stage+"_docs")
		fmt.Fprintf(w, "CREATE TEMP TABLE %s (doc jsonb) ON COMMIT DROP;\n", docs)
		wm := ""
		for {
			line, err := br.ReadString('\n')
			l := strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(l, wmMarker):
				wm = strings.TrimPrefix(l, wmMarker)
			case strings.HasPrefix(l, "{"):
				if !json.Valid([]byte(l)) {
					return "", fmt.Errorf("%s: a document that is not JSON", r.Table)
				}
				fmt.Fprintf(w, "INSERT INTO %s(doc) VALUES ('%s'::jsonb);\n", docs, strings.ReplaceAll(l, "'", "''"))
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", err
			}
		}
		exprs := make([]string, len(r.Columns))
		for i, c := range r.Columns {
			exprs[i] = MongoColumnExpr(c)
		}
		fmt.Fprintf(w, "INSERT INTO %s (%s) SELECT %s FROM %s WHERE jsonb_typeof(doc)='object';\n",
			qstage, strings.Join(cols, ", "), strings.Join(exprs, ", "), docs)
		return wm, nil
	}
	return "", fmt.Errorf("unsupported source")
}

// MongoColumnExpr reads a column of a landed collection from its document, as
// the first import made it (jsonColumn), into the column's type there.
func MongoColumnExpr(c PipelineColumn) string {
	kq := strings.ReplaceAll(c.Name, "'", "''")
	switch t := strings.ToLower(c.Type); {
	case c.Name == "_id":
		return fmt.Sprintf("coalesce(doc->'%s'->>'$oid', doc->>'%s')", kq, kq)
	case t == "jsonb":
		return fmt.Sprintf("doc->'%s'", kq)
	case t == "text":
		return fmt.Sprintf("doc->>'%s'", kq)
	default:
		return fmt.Sprintf("(doc->>'%s')::%s", kq, c.Type)
	}
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " / ")
}

// MongoMaxWatermark reads the highest value of a collection's watermark field
// as extended JSON, {"v": …}, before its first full read: what changes while
// that read runs is read again on the next run. "" when no document has it.
func MongoMaxWatermark(source string, a As, coll, field string) (string, error) {
	js := `function get(d,p){return p.split('.').reduce(function(o,k){return o==null?o:o[k]},d)}` +
		fmt.Sprintf("var f=%s,q={};q[f]={$exists:true};var s={};s[f]=-1;", jsStr(field)) +
		fmt.Sprintf("db.getCollection(%s).find(q).sort(s).limit(1).forEach(function(d){var v=get(d,f);if(v!=null)print(%s+EJSON.stringify({v:v},{relaxed:false}))});",
			jsStr(coll), jsStr(wmMarker))
	out, err := exec.Command("sudo", sudoArgs(mongoArgs(source, a, js))...).Output()
	if err != nil {
		return "", fmt.Errorf("could not reach the MongoDB source: %w", err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, wmMarker) {
			return strings.TrimSpace(strings.TrimPrefix(l, wmMarker)), nil
		}
	}
	return "", nil
}
