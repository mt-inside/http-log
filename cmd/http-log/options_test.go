package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func defaultOptions() options {
	return options{
		Verbosity:      "error",
		AdminAddr:      ":8081",
		ListenAddr:     ":8080",
		ServeTimeout:   60 * time.Second,
		EnrichTimeout:  10 * time.Second,
		Status:         200,
		ResponseFormat: "text",
		TLSAlgo:        "off",
		Output:         "auto",
		Timestamps:     "abs",
	}
}

// writeConfig writes a config file, named for its format, and returns its path
func writeConfig(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseOptions(t *testing.T) {
	cases := []struct {
		desc      string
		args      []string
		env       map[string]string
		config    [2]string // file name, contents
		want      func(*options)
		statusSet bool
	}{
		{desc: "defaults", want: func(*options) {}},
		{
			desc: "image entrypoint flags",
			args: []string{"-m", "-b", "-K=ecdsa"},
			want: func(o *options) { o.HeadSummary, o.BodySummary, o.TLSAlgo = true, true, "ecdsa" },
		},
		{
			desc: "-K without a value",
			args: []string{"-K"},
			want: func(o *options) { o.TLSAlgo = "rsa" },
		},
		{
			desc: "combined short flags, and values",
			args: []string{"-lmB", "-s", "404", "--timeout=5s", "-a", ":9090", "--timestamps", "rel"},
			want: func(o *options) {
				o.ConnectionSummary, o.HeadSummary, o.BodyFull = true, true, true
				o.Status, o.ServeTimeout, o.ListenAddr, o.Timestamps = 404, 5*time.Second, ":9090", "rel"
			},
			statusSet: true,
		},
		{
			desc: "environment variables",
			env:  map[string]string{"HTTPLOG_SELF_SIGNED_TLS": "ed25519", "HTTPLOG_HEAD": "true", "HTTPLOG_TIMEOUT": "30s", "HTTPLOG_STATUS": "418"},
			want: func(o *options) {
				o.TLSAlgo, o.HeadSummary, o.ServeTimeout, o.Status = "ed25519", true, 30*time.Second, 418
			},
			statusSet: true,
		},
		{
			desc:   "YAML config file",
			config: [2]string{"c.yaml", "self-signed-tls: mldsa\nhead-full: true\nstatus: 500\ntimeout: 2m\naddr: 127.0.0.1:1234\n"},
			want: func(o *options) {
				o.TLSAlgo, o.HeadFull, o.Status, o.ServeTimeout, o.ListenAddr = "mldsa", true, 500, 2*time.Minute, "127.0.0.1:1234"
			},
			statusSet: true,
		},
		{
			desc:   "TOML config file",
			config: [2]string{"c.toml", "passthrough-url = \"http://example.com\"\n"},
			want:   func(o *options) { o.PassthroughURL = "http://example.com" },
		},
		{
			desc:   "JSON config file",
			config: [2]string{"c.json", `{"response-format": "json", "body": true}`},
			want:   func(o *options) { o.ResponseFormat, o.BodySummary = "json", true },
		},
		{
			desc:   "flags override environment, which overrides config file",
			args:   []string{"-s", "404"},
			env:    map[string]string{"HTTPLOG_STATUS": "418", "HTTPLOG_SELF_SIGNED_TLS": "ed25519"},
			config: [2]string{"c.yaml", "status: 500\nself-signed-tls: ecdsa\noutput: json\n"},
			want: func(o *options) {
				o.Status, o.TLSAlgo, o.Output = 404, "ed25519", "json"
			},
			statusSet: true,
		},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			args := c.args
			if c.config[0] != "" {
				args = append(args, "--config-file", writeConfig(t, c.config[0], c.config[1]))
			}

			got, err := parseOptions(args)
			if err != nil {
				t.Fatal(err)
			}
			if got.isSet("status") != c.statusSet {
				t.Errorf("isSet(status) = %v, want %v", got.isSet("status"), c.statusSet)
			}

			want := defaultOptions()
			c.want(&want)
			got.isSet = nil
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("got  %+v\nwant %+v", *got, want)
			}
		})
	}
}

func TestParseOptionsErrors(t *testing.T) {
	cases := []struct {
		desc    string
		args    []string
		env     map[string]string
		config  [2]string
		wantErr string
	}{
		{desc: "bad choice by flag", args: []string{"-o", "fancy"}, wantErr: "must be one of auto, pretty, text, json"},
		{desc: "bad choice by environment", env: map[string]string{"HTTPLOG_OUTPUT": "fancy"}, wantErr: `invalid value "fancy" for output`},
		{desc: "bad choice by config file", config: [2]string{"c.yaml", "self-signed-tls: dsa\n"}, wantErr: `invalid value "dsa" for self-signed-tls`},
		{desc: "bad duration", env: map[string]string{"HTTPLOG_TIMEOUT": "soon"}, wantErr: "timeout"},
		{desc: "unknown flag", args: []string{"--nope"}, wantErr: "unknown flag: --nope"},
		{desc: "positional argument", args: []string{"foo"}, wantErr: `unknown command "foo"`},
		{desc: "-K value not attached with =", args: []string{"-K", "ecdsa"}, wantErr: `unknown command "ecdsa"`},
		{desc: "missing config file", args: []string{"--config-file", "/nonexistent/c.yaml"}, wantErr: "reading config file"},
		{desc: "unknown config file key", config: [2]string{"c.yaml", "nope: 1\n"}, wantErr: `unknown option "nope" in config file`},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			args := c.args
			if c.config[0] != "" {
				args = append(args, "--config-file", writeConfig(t, c.config[0], c.config[1]))
			}

			got, err := parseOptions(args)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("got %+v, %v; want error containing %q", got, err, c.wantErr)
			}
		})
	}
}
