package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"centralauth/internal/store/dbgen"
)

// InTx runs fn inside a transaction, committing if it returns nil and rolling
// back otherwise (including on panic).
func (s *Store) InTx(ctx context.Context, fn func(q *dbgen.Queries) error) (err error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()
	if err = fn(s.Q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
