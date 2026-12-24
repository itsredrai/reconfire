package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	cfg, err := parse([]string{"-t", "https://Example.com/", "-ports", "22,80-81", "-c", "4", "-timeout", "3s", "-json", "-"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.target != "example.com" || len(cfg.ports) != 3 || cfg.concurrent != 4 || cfg.timeout != 3*time.Second || cfg.json != "-" || cfg.out != "report.md" {
		t.Errorf("got %+v", cfg)
	}
}

func TestBadArguments(t *testing.T) {
	cases := map[string][]string{
		"no target":           {},
		"invalid target":      {"-t", "localhost"},
		"got an IP address":   {"-t", "192.0.2.1"},
		"invalid port":        {"-t", "example.com", "-ports", "80,http"},
		"at least 1":          {"-t", "example.com", "-c", "0"},
		"must be positive":    {"-t", "example.com", "-timeout", "0s"},
		"same place":          {"-t", "example.com", "-o", "-", "-json", "-"},
		"unexpected argument": {"-t", "example.com", "extra"},
		"not defined":         {"-nope"},
	}
	for want, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != exitUsage || !strings.Contains(stderr.String(), want) {
			t.Errorf("%v: code %d, %q; want %q", args, code, stderr.String(), want)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-version"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "reconfire ") {
		t.Errorf("version: code %d, %q", code, stdout.String())
	}
	if code := run([]string{"-h"}, &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "-json") {
		t.Errorf("help: code %d, %q", code, stderr.String())
	}
}
