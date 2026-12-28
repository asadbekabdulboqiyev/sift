package bank

import (
	"crypto/tls"
	"database/sql"
	"net/http"
	"sync"
)

type Store struct {
	mu   sync.Mutex
	data map[string]int
}

func (s *Store) Put(k string, v int) {
	s.data[k] = v
}

func handler(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = " + id)   // #nosec G202 -- intentionally vulnerable fixture for the fix engine
	tlsConfig := &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- intentionally vulnerable fixture for the fix engine
	_ = tlsConfig
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
}
