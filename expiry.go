package goaway

import (
	"container/list"
	"time"
)

type timedEntry[K comparable, V any] struct {
	key      K
	value    V
	deadline time.Time
}

// expiryTable is used under the Guard lock. Lookups enforce their own
// deadlines. A rotating queue lets writes reclaim unrelated stale entries
// with a fixed work budget, regardless of table size.
type expiryTable[K comparable, V any] struct {
	entries map[K]*list.Element
	queue   list.List
}

func (t *expiryTable[K, V]) get(key K, now time.Time) (value V, ok bool) {
	if elem := t.entries[key]; elem != nil {
		entry := elem.Value.(*timedEntry[K, V])
		if now.Before(entry.deadline) {
			return entry.value, true
		}
		t.remove(key)
	}
	return value, false
}

func (t *expiryTable[K, V]) remove(key K) {
	if elem := t.entries[key]; elem != nil {
		t.queue.Remove(elem)
		delete(t.entries, key)
	}
}

func (t *expiryTable[K, V]) set(key K, value V, deadline, now time.Time, limit int) bool {
	if elem := t.entries[key]; elem != nil {
		entry := elem.Value.(*timedEntry[K, V])
		entry.value = value
		entry.deadline = deadline
		return true
	}
	t.sweep(now, 16)
	if len(t.entries) >= limit {
		return false
	}
	if t.entries == nil {
		t.entries = make(map[K]*list.Element)
	}
	entry := &timedEntry[K, V]{key: key, value: value, deadline: deadline}
	t.entries[key] = t.queue.PushBack(entry)
	return true
}

func (t *expiryTable[K, V]) sweep(now time.Time, budget int) {
	for range min(budget, t.queue.Len()) {
		elem := t.queue.Front()
		entry := elem.Value.(*timedEntry[K, V])
		if now.Before(entry.deadline) {
			t.queue.MoveToBack(elem)
		} else {
			t.remove(entry.key)
		}
	}
}
