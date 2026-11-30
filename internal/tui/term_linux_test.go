//go:build linux

package tui

import (
	"os"
	"testing"
	"time"
)

func TestInputGatePauseKeepsKeysForOthers(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	g := newInputGate(r)
	got := make(chan string, 4)
	done := make(chan struct{})
	defer func() { // end of input stops the reader before the pipe goes away
		w.Close()
		<-done
		r.Close()
	}()
	go func() {
		defer close(done)
		buf := make([]byte, 16)
		for {
			n, err := g.Read(buf)
			if err != nil {
				return
			}
			got <- string(buf[:n])
		}
	}()

	w.WriteString("a")
	select {
	case s := <-got:
		if s != "a" {
			t.Fatalf("read %q", s)
		}
	case <-time.After(time.Second):
		t.Fatal("a running gate should deliver input")
	}

	g.pause()
	w.WriteString("b") // typed into the editor: the UI must not take it
	select {
	case s := <-got:
		t.Fatalf("a paused gate read %q", s)
	case <-time.After(200 * time.Millisecond):
	}
	buf := make([]byte, 4)
	if n, _ := r.Read(buf); string(buf[:n]) != "b" {
		t.Fatalf("the byte should still be in the terminal queue, got %q", buf[:n])
	}

	g.resume()
	w.WriteString("c")
	select {
	case s := <-got:
		if s != "c" {
			t.Fatalf("after resume read %q", s)
		}
	case <-time.After(time.Second):
		t.Fatal("resume should deliver input again")
	}
}
