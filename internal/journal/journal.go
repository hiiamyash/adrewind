// Package journal is ADRewind's append-only, hash-chained change ledger.
//
// Every directory write that passes through the proxy is recorded here
// *before* it is forwarded, together with the value it is about to
// overwrite (its "before-image"). Later events (the server's answer, a
// rollback, a verification) are appended as new records; nothing is ever
// edited in place. Each record carries the hash of the one before it, so a
// deleted or altered line breaks the chain and Verify reports it.
//
// When a key is supplied every line is sealed with AES-256-GCM, because
// before-images can hold sensitive values such as key credentials.
package journal

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Record types.
const (
	TypeChange = "change" // a write was intercepted; holds the before-image
	TypeResult = "result" // the server answered the write
	TypeRevert = "revert" // a rollback was attempted
	TypeAccept = "accept" // an operator accepted a change that cannot be rolled back
)

// Operation kinds, matching the LDAP operation that was intercepted.
const (
	OpModify   = "modify"
	OpAdd      = "add"
	OpDelete   = "delete"
	OpModifyDN = "modifydn"
)

// Modification is one attribute change inside a Modify request.
type Modification struct {
	// Op is "add", "delete" or "replace", as in RFC 4511.
	Op   string `json:"op"`
	Attr string `json:"attr"`
	// Values are base64, like BeforeImage.Attrs, so binary values survive.
	Values []string `json:"values,omitempty"`
}

// BeforeImage is the state of the object before the write was applied.
type BeforeImage struct {
	// Captured is true when the proxy managed to read the object first.
	// A change with Captured=false can be listed but not rolled back.
	Captured bool `json:"captured"`
	// Existed is false when the object was not there (an Add).
	Existed bool `json:"existed"`
	// Attrs holds the original values of every attribute the write touches,
	// or of the whole object for a Delete. Values are base64 so binary
	// attributes such as nTSecurityDescriptor survive JSON intact.
	Attrs map[string][]string `json:"attrs,omitempty"`
	// Error explains why the capture failed, when it did.
	Error string `json:"error,omitempty"`
}

// Record is one line of the journal.
type Record struct {
	Seq      int       `json:"seq"`
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	ChangeID string    `json:"change_id"`
	Operator string    `json:"operator,omitempty"`

	// TypeChange fields.
	Op           string         `json:"op,omitempty"`
	DN           string         `json:"dn,omitempty"`
	NewRDN       string         `json:"new_rdn,omitempty"`
	DeleteOldRDN bool           `json:"delete_old_rdn,omitempty"`
	NewSuperior  string         `json:"new_superior,omitempty"`
	Changes      []Modification `json:"changes,omitempty"`
	Before       *BeforeImage   `json:"before,omitempty"`
	Technique    string         `json:"technique,omitempty"`
	Attack       string         `json:"attack,omitempty"`
	Client       string         `json:"client,omitempty"`

	// TypeResult and TypeRevert fields.
	ResultCode int    `json:"result_code,omitempty"`
	Success    bool   `json:"success,omitempty"`
	Verified   bool   `json:"verified,omitempty"`
	Detail     string `json:"detail,omitempty"`

	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// hashRecord hashes a record with its Hash field cleared, chained to prev.
func hashRecord(r Record) (string, error) {
	r.Hash = ""
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(r.PrevHash+"\n"), b...))
	return hex.EncodeToString(sum[:]), nil
}

// Journal appends records to a file. It is safe for concurrent use.
type Journal struct {
	mu       sync.Mutex
	path     string
	aead     cipher.AEAD
	operator string
	seq      int
	lastHash string
	now      func() time.Time
}

// Option configures a Journal.
type Option func(*Journal)

// WithKey seals every line with AES-256-GCM. The key must be 32 bytes.
func WithKey(key []byte) Option {
	return func(j *Journal) {
		if len(key) != 32 {
			return
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return
		}
		j.aead = aead
	}
}

// WithOperator stamps every record with the operator's name.
func WithOperator(name string) Option { return func(j *Journal) { j.operator = name } }

// WithClock overrides the clock, for tests.
func WithClock(now func() time.Time) Option { return func(j *Journal) { j.now = now } }

// ErrBadKey is returned when an encrypted journal is opened with the wrong
// key or without one.
var ErrBadKey = errors.New("journal: cannot decrypt line (wrong or missing key)")

// Open opens or creates the journal at path and positions it after the last
// record, so new records continue the existing chain.
func Open(path string, opts ...Option) (*Journal, error) {
	j := &Journal{path: path, now: func() time.Time { return time.Now().UTC() }}
	for _, o := range opts {
		o(j)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	recs, err := j.ReadAll()
	if err != nil {
		return nil, err
	}
	if n := len(recs); n > 0 {
		j.seq = recs[n-1].Seq
		j.lastHash = recs[n-1].Hash
	}
	return j, nil
}

// Path returns the journal's file path.
func (j *Journal) Path() string { return j.path }

// NewChangeID returns a short random identifier such as "C-1a2b3c4d".
func NewChangeID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "C-" + hex.EncodeToString(b[:])
}

// Append completes r (sequence, time, operator, hash chain) and writes it.
// The returned record is the one written.
func (j *Journal) Append(r Record) (Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	r.Seq = j.seq + 1
	if r.Time.IsZero() {
		r.Time = j.now()
	}
	if r.Operator == "" {
		r.Operator = j.operator
	}
	r.PrevHash = j.lastHash
	h, err := hashRecord(r)
	if err != nil {
		return Record{}, err
	}
	r.Hash = h

	line, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	if j.aead != nil {
		line, err = j.seal(line)
		if err != nil {
			return Record{}, err
		}
	}

	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return Record{}, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return Record{}, err
	}
	// Sync so a crash right after forwarding the write cannot lose the
	// before-image that the rollback depends on.
	if err := f.Sync(); err != nil {
		f.Close()
		return Record{}, err
	}
	if err := f.Close(); err != nil {
		return Record{}, err
	}
	j.seq = r.Seq
	j.lastHash = r.Hash
	return r, nil
}

func (j *Journal) seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, j.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := j.aead.Seal(nil, nonce, plain, nil)
	out := base64.StdEncoding.EncodeToString(append(nonce, ct...))
	return []byte("enc:" + out), nil
}

func (j *Journal) open(line string) ([]byte, error) {
	if !strings.HasPrefix(line, "enc:") {
		return []byte(line), nil
	}
	if j.aead == nil {
		return nil, ErrBadKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "enc:"))
	if err != nil {
		return nil, ErrBadKey
	}
	ns := j.aead.NonceSize()
	if len(raw) < ns {
		return nil, ErrBadKey
	}
	plain, err := j.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return nil, ErrBadKey
	}
	return plain, nil
}

// ReadAll returns every record in file order.
func (j *Journal) ReadAll() ([]Record, error) {
	f, err := os.Open(j.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	return j.decode(f)
}

func (j *Journal) decode(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		plain, err := j.open(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		var rec Record
		if err := json.Unmarshal(plain, &rec); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

// Verify checks the hash chain and sequence numbers. It returns nil when the
// journal is intact, or an error naming the first broken record.
func (j *Journal) Verify() error {
	recs, err := j.ReadAll()
	if err != nil {
		return err
	}
	prev := ""
	for i, r := range recs {
		if r.Seq != i+1 {
			return fmt.Errorf("record %d: sequence %d, want %d (record removed or reordered)", i+1, r.Seq, i+1)
		}
		if r.PrevHash != prev {
			return fmt.Errorf("record %d: chain broken (previous hash does not match)", r.Seq)
		}
		h, err := hashRecord(r)
		if err != nil {
			return err
		}
		if h != r.Hash {
			return fmt.Errorf("record %d: hash mismatch (record altered)", r.Seq)
		}
		prev = r.Hash
	}
	return nil
}

// Status of a change, as rebuilt from the journal.
const (
	StatusPending      = "pending"       // intercepted, no answer seen yet
	StatusApplied      = "applied"       // the server accepted the write
	StatusRejected     = "rejected"      // the server refused it; nothing to undo
	StatusReverted     = "reverted"      // rolled back and the read-back matched
	StatusRevertFailed = "revert-failed" // rollback failed or the read-back did not match
	StatusAccepted     = "accepted"      // left in place on purpose, with a written reason
)

// Change is the replayed state of one intercepted write.
type Change struct {
	Record              // the original TypeChange record
	Status       string `json:"status"`
	ResultCode   int    `json:"result_code"`
	RevertDetail string `json:"revert_detail,omitempty"`
}

// NeedsRollback reports whether the change may still be in the directory.
// A pending change is included: the proxy never saw the server's answer, so
// the write may have been applied. Rollback finds out by reading it back.
func (c Change) NeedsRollback() bool {
	return c.Status == StatusApplied || c.Status == StatusRevertFailed || c.Status == StatusPending
}

// Replay rebuilds the state of every change, ordered by sequence.
func Replay(recs []Record) []Change {
	byID := map[string]*Change{}
	var order []string
	for _, r := range recs {
		switch r.Type {
		case TypeChange:
			c := &Change{Record: r, Status: StatusPending}
			byID[r.ChangeID] = c
			order = append(order, r.ChangeID)
		case TypeResult:
			c, ok := byID[r.ChangeID]
			if !ok {
				continue
			}
			c.ResultCode = r.ResultCode
			if r.Success {
				c.Status = StatusApplied
			} else {
				c.Status = StatusRejected
			}
		case TypeRevert:
			c, ok := byID[r.ChangeID]
			if !ok {
				continue
			}
			c.RevertDetail = r.Detail
			if r.Success && r.Verified {
				c.Status = StatusReverted
			} else {
				c.Status = StatusRevertFailed
			}
		case TypeAccept:
			c, ok := byID[r.ChangeID]
			if !ok {
				continue
			}
			c.RevertDetail = r.Detail
			c.Status = StatusAccepted
		}
	}
	out := make([]Change, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Seq < out[b].Seq })
	return out
}

// Changes reads the journal and replays it.
func (j *Journal) Changes() ([]Change, error) {
	recs, err := j.ReadAll()
	if err != nil {
		return nil, err
	}
	return Replay(recs), nil
}

// GenerateKey returns a new random 32-byte key.
func GenerateKey() ([]byte, error) {
	k := make([]byte, 32)
	_, err := rand.Read(k)
	return k, err
}

// WriteKeyFile writes key hex-encoded with mode 0600, refusing to overwrite.
func WriteKeyFile(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(hex.EncodeToString(key) + "\n")
	return err
}

// ReadKeyFile reads a key written by WriteKeyFile.
func ReadKeyFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", path, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("key file %s: want 32 bytes, got %d", path, len(key))
	}
	return key, nil
}
