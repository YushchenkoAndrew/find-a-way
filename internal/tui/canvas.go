package tui

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// SGR styles. A style is just the concatenated escape codes; the empty
// string is "default". Colours are Catppuccin Mocha (truecolor), the same
// values as the lazygit theme: https://catppuccin.com/palette
const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	reverse = "\x1b[7m"

	red      = "\x1b[38;2;243;139;168m" // f38ba8
	green    = "\x1b[38;2;166;227;161m" // a6e3a1  active border
	yellow   = "\x1b[38;2;249;226;175m" // f9e2af
	blue     = "\x1b[38;2;137;180;250m" // 89b4fa  options text
	magenta  = "\x1b[38;2;203;166;247m" // cba6f7  mauve
	cyan     = "\x1b[38;2;148;226;213m" // 94e2d5  teal
	dim      = "\x1b[38;2;127;132;156m" // 7f849c  overlay1: secondary text
	inactive = "\x1b[38;2;166;173;200m" // a6adc8  inactive border

	selBg = "\x1b[48;2;49;50;68m" // 313244  selected line
)

// seg is a run of text with one style; line is a row of segments.
type seg struct{ t, st string }
type line []seg

func plain(t string) seg      { return seg{t: t} }
func styled(t, st string) seg { return seg{t: t, st: st} }
func ln(parts ...seg) line    { return line(parts) }

func (l line) width() int {
	n := 0
	for _, s := range l {
		n += utf8.RuneCountInString(sanitize(s.t))
	}
	return n
}

func padRight(s string, n int) string {
	if c := utf8.RuneCountInString(s); c < n {
		return s + strings.Repeat(" ", n-c)
	}
	return s
}

// fit shortens s to n columns, ending in "…" if it was cut.
func fit(s string, n int) string {
	if n < 1 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// sanitize makes s safe to draw on one terminal row.
func sanitize(s string) string {
	s = strings.ReplaceAll(s, "\t", "    ")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

type rect struct{ x, y, w, h int }

func (r rect) contains(x, y int) bool { return x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h }

func (r rect) inner() rect { return rect{r.x + 1, r.y + 1, max(r.w-2, 0), max(r.h-2, 0)} }

type cell struct {
	r  rune
	st string
}

// canvas is a w×h grid of styled cells. Everything is drawn into it and
// then written to the terminal in one go, which is what makes side-by-side
// panels and floating popups straightforward.
type canvas struct {
	w, h  int
	cells []cell
}

func newCanvas(w, h int) *canvas {
	c := &canvas{w: w, h: h, cells: make([]cell, w*h)}
	for i := range c.cells {
		c.cells[i] = cell{r: ' '}
	}
	return c
}

func (c *canvas) put(x, y int, r rune, st string) {
	if x < 0 || y < 0 || x >= c.w || y >= c.h {
		return
	}
	c.cells[y*c.w+x] = cell{r, st}
}

// text writes s at (x,y), clipped to maxW columns; it returns the columns used.
func (c *canvas) text(x, y int, s, st string, maxW int) int {
	n := 0
	for _, r := range sanitize(s) {
		if n >= maxW {
			break
		}
		c.put(x+n, y, r, st)
		n++
	}
	return n
}

// drawLine renders l into a w-wide slot at (x,y). Every cell gets bg added
// to its style, and the slot is padded with bg-styled spaces. Text that
// doesn't fit is cut with an ellipsis.
func (c *canvas) drawLine(x, y, w int, l line, bg string) {
	if w <= 0 {
		return
	}
	col := 0
	total := l.width()
	for _, s := range l {
		for _, r := range sanitize(s.t) {
			if col >= w {
				break
			}
			if total > w && col == w-1 {
				r = '…'
			}
			c.put(x+col, y, r, s.st+bg)
			col++
		}
	}
	for ; col < w; col++ {
		c.put(x+col, y, ' ', bg)
	}
}

func (c *canvas) clear(r rect) {
	for y := r.y; y < r.y+r.h; y++ {
		for x := r.x; x < r.x+r.w; x++ {
			c.put(x, y, ' ', "")
		}
	}
}

// border draws a rounded box. title goes into the top edge, left, and
// subtitle into the bottom edge, right.
func (c *canvas) border(r rect, st string, title line, subtitle line) {
	if r.w < 2 || r.h < 2 {
		return
	}
	c.put(r.x, r.y, '╭', st)
	c.put(r.x+r.w-1, r.y, '╮', st)
	c.put(r.x, r.y+r.h-1, '╰', st)
	c.put(r.x+r.w-1, r.y+r.h-1, '╯', st)
	for x := r.x + 1; x < r.x+r.w-1; x++ {
		c.put(x, r.y, '─', st)
		c.put(x, r.y+r.h-1, '─', st)
	}
	for y := r.y + 1; y < r.y+r.h-1; y++ {
		c.put(r.x, y, '│', st)
		c.put(r.x+r.w-1, y, '│', st)
	}
	if tw := title.width(); tw > 0 {
		avail := r.w - 4
		l := append(line{plain(" ")}, title...)
		l = append(l, plain(" "))
		c.drawLine(r.x+2, r.y, min(tw+2, avail), l, "")
	}
	if sw := subtitle.width(); sw > 0 {
		avail := r.w - 4
		l := append(line{plain(" ")}, subtitle...)
		l = append(l, plain(" "))
		w := min(sw+2, avail)
		c.drawLine(r.x+r.w-2-w, r.y+r.h-1, w, l, "")
	}
}

// String renders the whole canvas as one escape-coded frame.
func (c *canvas) String() string {
	var b strings.Builder
	for y := 0; y < c.h; y++ {
		fmt.Fprintf(&b, "\x1b[%d;1H", y+1)
		cur := ""
		for x := 0; x < c.w; x++ {
			ce := c.cells[y*c.w+x]
			if ce.st != cur {
				b.WriteString(reset)
				b.WriteString(ce.st)
				cur = ce.st
			}
			b.WriteRune(ce.r)
		}
		if cur != "" {
			b.WriteString(reset)
		}
	}
	return b.String()
}

// Plain returns the canvas as unstyled text, one string per row (for tests).
func (c *canvas) Plain() []string {
	rows := make([]string, c.h)
	for y := 0; y < c.h; y++ {
		var b strings.Builder
		for x := 0; x < c.w; x++ {
			b.WriteRune(c.cells[y*c.w+x].r)
		}
		rows[y] = b.String()
	}
	return rows
}
