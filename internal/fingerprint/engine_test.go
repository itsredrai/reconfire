package fingerprint

import (
	"net/http"
	"reflect"
	"testing"
)

func header(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name   string
		header http.Header
		body   string
		title  string
		want   []string
	}{
		{name: "nothing", header: header(), want: []string{}},
		{name: "server", header: header("Server", "nginx/1.27.0"), want: []string{"nginx"}},
		{name: "second cookie", header: header("Set-Cookie", "a=1", "Set-Cookie", "laravel_session=x; path=/"), want: []string{"laravel"}},
		{name: "cookie value is not a name", header: header("Set-Cookie", "seen=PHPSESSID"), want: []string{}},
		{name: "header presence", header: header("X-Jenkins", "2.440"), want: []string{"jenkins"}},
		{name: "empty header", header: header("X-Amz-Cf-Id", ""), want: []string{"cloudfront"}},
		{name: "body", header: header(), body: `<div id="__next"></div><script src="/_next/static/a.js">`, want: []string{"next.js", "react"}},
		{name: "a mention is not a use", header: header(), body: `<p>We compared Tailwind, wix.com and Magento</p>`, want: []string{}},
		{name: "title", header: header(), title: "Grafana", want: []string{"grafana"}},
		{name: "article about it", header: header(), title: "How we use Grafana", want: []string{}},
	}
	for _, c := range cases {
		if got := Default().Detect(c.header, []byte(c.body), c.title); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSignaturesAreComplete(t *testing.T) {
	names := map[string]struct{}{}
	for _, s := range builtinSignatures() {
		names[s.name] = struct{}{}
		if s.header == "" && s.cookie == "" && s.body == nil && s.title == nil {
			t.Errorf("%s matches nothing", s.name)
		}
	}
	if len(names) < 40 {
		t.Errorf("%d technologies", len(names))
	}
}
