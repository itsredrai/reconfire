package text

import "testing"

func TestClean(t *testing.T) {
	cases := map[string]string{
		"  Hello \r\n\t world ":          "Hello world",
		"\xff\xfb\x01SSH-2.0\x00OpenSSH": "SSH-2.0 OpenSSH",
		"\x1b[31mred":                    "[31mred",
		"Привет\u202emoc":                "Привет moc",
		"":                               "",
	}
	for raw, want := range cases {
		if got := Clean(raw); got != want {
			t.Errorf("Clean(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("баннер", 3); got != "бан…" {
		t.Errorf("got %q", got)
	}
	if got := Truncate("short", 10); got != "short" {
		t.Errorf("got %q", got)
	}
}
