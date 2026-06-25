package cfaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type MemoryTokenStore struct {
	mu      sync.Mutex
	records map[string]*TokenRecord
}

func NewMemoryTokenStore() *MemoryTokenStore {
	return &MemoryTokenStore{records: map[string]*TokenRecord{}}
}

func (s *MemoryTokenStore) Load(_ context.Context, resourceURL string) (*TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[resourceURL]
	if record == nil {
		return nil, nil
	}
	return cloneToken(record), nil
}

func (s *MemoryTokenStore) Save(_ context.Context, record *TokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[record.ResourceURL] = cloneToken(record)
	return nil
}

func (s *MemoryTokenStore) Delete(_ context.Context, resourceURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, resourceURL)
	return nil
}

type FileTokenStore struct {
	Path string
	mu   sync.Mutex
}

func NewFileTokenStore(path string) *FileTokenStore {
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".cf-access-auth-fetch", "tokens.json")
	}
	return &FileTokenStore{Path: path}
}

func (s *FileTokenStore) Load(_ context.Context, resourceURL string) (*TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.readAll()
	if err != nil {
		return nil, err
	}
	record := records[resourceURL]
	if record == nil {
		return nil, nil
	}
	return cloneToken(record), nil
}

func (s *FileTokenStore) Save(_ context.Context, record *TokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.readAll()
	if err != nil {
		return err
	}
	records[record.ResourceURL] = cloneToken(record)
	return s.writeAll(records)
}

func (s *FileTokenStore) Delete(_ context.Context, resourceURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.readAll()
	if err != nil {
		return err
	}
	delete(records, resourceURL)
	return s.writeAll(records)
}

func (s *FileTokenStore) readAll() (map[string]*TokenRecord, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]*TokenRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	var records map[string]*TokenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	if records == nil {
		records = map[string]*TokenRecord{}
	}
	return records, nil
}

func (s *FileTokenStore) writeAll(records map[string]*TokenRecord) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.%d.tmp", s.Path, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		return err
	}
	return os.Chmod(s.Path, 0o600)
}
