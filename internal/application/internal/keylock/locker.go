// Package keylock provides process-local serialization for independently owned keys.
package keylock

import "sync"

// Locker's zero value is ready for use. A key is retained only while a caller
// holds or is waiting for its lock. A Locker must not be copied after first use.
type Locker struct {
	mu    sync.Mutex
	locks map[string]*entry
}

type entry struct {
	mu   sync.Mutex
	refs int
}

// Lock acquires the key and returns a release function that must be called once.
func (l *Locker) Lock(key string) func() {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = make(map[string]*entry)
	}
	lock := l.locks[key]
	if lock == nil {
		lock = &entry{}
		l.locks[key] = lock
	}
	lock.refs++
	l.mu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		l.mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(l.locks, key)
		}
		l.mu.Unlock()
	}
}
