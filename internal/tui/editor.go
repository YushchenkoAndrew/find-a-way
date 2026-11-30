package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"faw/internal/capture"
)

// editorCommand is the user's editor as a shell fragment: $VISUAL, then
// $EDITOR, then the first of vim, nvim, vi, nano that is installed. It is empty
// when there is none.
func editorCommand() string {
	for _, v := range []string{"VISUAL", "EDITOR"} {
		if e := strings.TrimSpace(os.Getenv(v)); e != "" {
			return e
		}
	}
	for _, e := range []string{"vim", "nvim", "vi", "nano"} {
		if _, err := exec.LookPath(e); err == nil {
			return e
		}
	}
	return ""
}

// dataFile is the whole payload of p as a file for an editor: text when it is
// text (JSON indented, CRLF made LF), the raw bytes when it is binary. ext
// says which it is, so the editor can pick a syntax.
func dataFile(p *capture.Packet) (data []byte, ext string) {
	pay := p.Payload()
	text := prettyPayload(pay)
	if _, binary := cleanText(text); binary {
		return pay, "bin"
	}
	data = bytes.ReplaceAll([]byte(text), []byte("\r\n"), []byte("\n"))
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	switch {
	case looksHTTP(pay):
		ext = "http"
	case json.Valid(bytes.TrimSpace(pay)):
		ext = "json"
	default:
		ext = "txt"
	}
	return data, ext
}

// capEdit opens the full payload of the selected packet in the editor.
func (a *App) capEdit(c *capView) {
	a.capSync(c)
	p := c.selected()
	switch {
	case p == nil:
		return
	case len(p.Payload()) == 0:
		c.setNote(a, fmt.Sprintf("packet %d has no data to open (headers only)", p.No))
		return
	}
	ed := editorCommand()
	if ed == "" {
		c.setNote(a, "no editor found: set $EDITOR (or $VISUAL)")
		return
	}
	dir, err := os.MkdirTemp("", "faw-")
	if err != nil {
		c.setNote(a, "cannot make a temporary file: "+err.Error())
		return
	}
	defer os.RemoveAll(dir)
	data, ext := dataFile(p)
	path := filepath.Join(dir, fmt.Sprintf("faw-packet-%d.%s", p.No, ext))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		c.setNote(a, "cannot write the data: "+err.Error())
		return
	}
	// Like git does it: the shell splits "nvim -u NONE" and quoting correctly.
	cmd := exec.Command("sh", "-c", ed+` "$@"`, "sh", path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	run := func() { err = cmd.Run() }
	if a.suspend != nil {
		a.suspend(run)
	} else {
		run()
	}
	switch {
	case err != nil:
		c.setNote(a, fmt.Sprintf("editor %q failed: %v", ed, err))
	case p.Len > len(p.Data):
		c.setNote(a, fmt.Sprintf("packet %d: only %d of %d bytes were captured", p.No, len(p.Data), p.Len))
	}
}
