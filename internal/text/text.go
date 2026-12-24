package text

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}

func Clean(s string) string {
	return strings.Join(strings.Fields(Printable(s)), " ")
}

func Truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}
