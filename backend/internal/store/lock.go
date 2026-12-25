package store

import (
	"context"
	"time"
)

// TryLock takes a session-level Postgres advisory lock on a dedicated pooled
// connection. The lock lives exactly as long as that connection is held, so if
// the process dies the server releases it automatically.
func (s *Store) TryLock(ctx context.Context, key int64) (func(), bool, error) {
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return nil, false, err
	}
	var ok bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, err
	}
	if !ok {
		conn.Release()
		return nil, false, nil
	}
	release := func() {
		// Fresh context: the job's may already be cancelled at shutdown.
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(uctx, "SELECT pg_advisory_unlock($1)", key); err != nil {
			// Destroy rather than return a connection that may still hold the lock.
			_ = conn.Conn().Close(uctx)
		}
		conn.Release()
	}
	return release, true, nil
}
