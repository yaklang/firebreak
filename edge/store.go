package edge

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/flock"

	_ "github.com/mattn/go-sqlite3"
	"github.com/yaklang/firebreak/contracts"
)

type store struct {
	observer        atomic.Pointer[localObserver]
	routing         atomic.Pointer[localRouting]
	responses       atomic.Pointer[localResponses]
	lock            *flock.Flock
	db              *sql.DB
	events          chan contracts.Event
	done            chan struct{}
	gate            sync.RWMutex
	closed          bool
	dropped         atomic.Uint64
	writes          atomic.Uint64
	lastWriteMicros atomic.Int64
}

func openStore(dir string) (*store, error) {
	if dir == "" {
		return nil, errors.New("missing local data directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	name, err := filepath.Abs(filepath.Join(dir, "edge.sqlite3"))
	if err != nil {
		return nil, err
	}
	lock := flock.New(name + ".lock")
	ok, err := lock.TryLock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("该数据目录已有运行中的 Edge")
	}
	started := false
	defer func() {
		if !started {
			_ = lock.Close()
		}
	}()
	file, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	path := filepath.ToSlash(name)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite3", u.String()+"?_journal_mode=WAL&_busy_timeout=2000&_synchronous=NORMAL")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version > 1 {
		db.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("本机数据由更高版本创建，请使用兼容版本或恢复备份")
	}
	if _, err = db.Exec(`
        PRAGMA journal_size_limit = 4194304;
        CREATE TABLE IF NOT EXISTS site (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, config TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, created INTEGER, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS by_time ON events(created);
        CREATE TABLE IF NOT EXISTS reviews(id TEXT PRIMARY KEY, event_id TEXT, created INTEGER, preview TEXT NOT NULL);
        PRAGMA user_version = 1;`); err != nil {
		db.Close()
		return nil, err
	}
	s := &store{lock: lock, db: db, events: make(chan contracts.Event, 1024), done: make(chan struct{})}
	if err = s.trim(); err != nil {
		db.Close()
		return nil, err
	}
	started = true
	go s.writer()
	return s, nil
}

func (s *store) load() (c contracts.Policy, err error) {
	var data []byte
	err = s.db.QueryRow("SELECT config FROM site WHERE id=1").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &c)
	}
	return
}

var ErrConflict = errors.New("配置已变更，请刷新后重试")

func (s *store) save(c contracts.Policy) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	// The single row and compare-and-swap are one SQLite statement even
	// when two local callers race to perform the first setup.
	result, err := s.db.Exec(`INSERT INTO site(id,revision,config) VALUES(1,?,?)
    ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,config=excluded.config
    WHERE site.revision=excluded.revision-1`, c.Revision, string(data))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrConflict
	}
	return err
}

func (s *store) TryRecord(e contracts.Event) bool {
	s.gate.RLock()
	defer s.gate.RUnlock()
	if !s.closed {
		select {
		case s.events <- e:
			return true
		default:
		}
	}
	s.dropped.Add(1)
	return false
}
func (s *store) writer() {
	defer close(s.done)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	batch := make([]contracts.Event, 0, 100)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		start := time.Now()
		if err := s.write(batch); err != nil {
			s.dropped.Add(uint64(len(batch)))
		} else {
			s.writes.Add(uint64(len(batch)))
		}
		s.lastWriteMicros.Store(time.Since(start).Microseconds())
		batch = batch[:0]
	}
	for {
		select {
		case e, ok := <-s.events:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}
func (s *store) write(batch []contracts.Event) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	insert, err := tx.Prepare("INSERT INTO events(id,created,data) VALUES(?,?,?)")
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, e := range batch {
		data, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err = insert.Exec(e.ID, e.Time.Unix(), string(data)); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM events WHERE seq<=(SELECT MAX(seq) FROM events)-10000 OR created<?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *store) trim() error {
	_, err := s.db.Exec("DELETE FROM events WHERE created<?; DELETE FROM reviews WHERE created<?", time.Now().Add(-7*24*time.Hour).Unix(), time.Now().Add(-30*24*time.Hour).Unix())
	return err
}
func (s *store) recent() ([]contracts.Event, error) {
	events := make([]contracts.Event, 0, 60)
	rows, err := s.db.Query("SELECT data FROM events ORDER BY seq DESC LIMIT 60")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var e contracts.Event
		if err = rows.Scan(&data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &e); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
func (s *store) close() error {
	s.gate.Lock()
	if s.closed {
		s.gate.Unlock()
		return nil
	}
	s.closed = true
	close(s.events)
	s.gate.Unlock()
	<-s.done
	return errors.Join(s.db.Close(), s.lock.Close())
}
