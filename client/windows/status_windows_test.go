package main

import (
	"fmt"
	"os"
	"sync"
	"testing"
)

func TestConcurrentWorkerStatus(t *testing.T) {
	s := installation{data: t.TempDir()}
	if err := s.stage("full", "retrying"); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("full retrying pid=%d", os.Getpid())
	done := make(chan struct{})
	errors := make(chan error, 2)
	var readers sync.WaitGroup
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				got, err := s.readStatus()
				if err != nil || got != want {
					errors <- fmt.Errorf("read %q, want %q (error %v)", got, want, err)
					return
				}
			}
		}()
	}
	for range 200 {
		if err := s.stage("full", "retrying"); err != nil {
			t.Error(err)
			break
		}
	}
	close(done)
	readers.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}
