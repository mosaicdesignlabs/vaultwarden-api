// Package audit provides a structured, value-free audit log for vault access.
//
// Every read/write/delete is recorded with the calling key's name, the action,
// the item name (never the secret value), the result, and the source IP. Events
// are always emitted to stdout as JSON; if a path is configured they are also
// appended to a JSONL file for durable retention / shipping to a log pipeline.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Result values.
const (
	ResultOK     = "ok"
	ResultDenied = "denied"
	ResultError  = "error"
)

// Event is a single audit record. It never contains secret values.
type Event struct {
	Time   string `json:"time"`
	Key    string `json:"key"`
	Action string `json:"action"`
	Item   string `json:"item,omitempty"`
	Result string `json:"result"`
	IP     string `json:"ip,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Logger writes audit events to stdout and, optionally, an append-only file.
type Logger struct {
	mu  sync.Mutex
	f   *os.File
	out *os.File
}

// New opens an audit logger. If path is empty, events go to stdout only.
func New(path string) (*Logger, error) {
	l := &Logger{out: os.Stdout}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		l.f = f
	}
	return l, nil
}

// Log records an event. Time is stamped here if the caller left it blank.
func (l *Logger) Log(ev Event) {
	if ev.Time == "" {
		ev.Time = time.Now().UTC().Format(time.RFC3339)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(append([]byte("AUDIT "), line...))
	if l.f != nil {
		_, _ = l.f.Write(line)
	}
}

// Close closes the underlying file, if any.
func (l *Logger) Close() error {
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}
