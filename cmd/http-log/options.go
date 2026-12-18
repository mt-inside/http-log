package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/mt-inside/http-log/pkg/output"
)

// Keys are the long option names: used for flags, config file keys, and (prefixed, upper-cased, - to _) environment variables.
type options struct {
	// TODO: passthrough's upstream request has no timeout - https://blog.cloudflare.com/the-complete-guide-to-golang-net-http-timeouts/

	/* Admin */
	Verbosity string `mapstructure:"verbosity"`
	AdminAddr string `mapstructure:"admin-addr"`

	/* Network options */
	ListenAddr    string        `mapstructure:"addr"`
	ServeTimeout  time.Duration `mapstructure:"timeout"`
	EnrichTimeout time.Duration `mapstructure:"handle-timeout"`
	Http11        bool          `mapstructure:"http-11"`

	/* Response options */
	Status          int    `mapstructure:"status"`
	ResponseFormat  string `mapstructure:"response-format"`
	PassthroughAuto bool   `mapstructure:"passthrough-auto"`
	PassthroughURL  string `mapstructure:"passthrough-url"`

	/* TLS and validation */
	Cert            string `mapstructure:"cert"`
	Key             string `mapstructure:"key"`
	TLSAlgo         string `mapstructure:"self-signed-tls"`
	ClientCA        string `mapstructure:"ca"`
	JWTValidatePath string `mapstructure:"jwt-validate-key"`

	/* Output options */
	Output              string `mapstructure:"output"`
	output.RendererOpts `mapstructure:",squash"`

	// isSet reports whether an option was given by flag, environment variable, or config file, ie not left at its default
	isSet func(key string) bool
}

const envPrefix = "HTTPLOG"

// enumFlag is a flag value that must be one of a fixed set
type enumFlag struct {
	value   string
	choices []string
}

func (e *enumFlag) String() string { return e.value }
func (e *enumFlag) Type() string   { return strings.Join(e.choices, "|") } // Shown as the value placeholder in --help
func (e *enumFlag) Set(v string) error {
	if !slices.Contains(e.choices, v) {
		return fmt.Errorf("must be one of %s", strings.Join(e.choices, ", "))
	}
	e.value = v
	return nil
}

// parseOptions parses args (excluding the program name), environment variables, and any config file.
// It returns nil options and nil error if nothing should be run, eg --help was given.
func parseOptions(args []string) (*options, error) {
	ran := false
	cmd := &cobra.Command{
		Use:   "http-log",
		Short: "Logs HTTP requests, and the connections and TLS sessions that carry them",
		Long: "Logs HTTP requests, and the connections and TLS sessions that carry them.\n\n" +
			"Every option can also be set with an environment variable, " + envPrefix + "_<OPTION> (eg " + envPrefix + "_SELF_SIGNED_TLS=ecdsa), " +
			"or in a YAML, TOML, or JSON file given by --config-file, keyed by option name (eg self-signed-tls: ecdsa). " +
			"Flags take precedence over environment variables, which take precedence over the config file.",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(*cobra.Command, []string) error {
			ran = true
			return nil
		},
	}
	cmd.SetArgs(args)

	fs := cmd.Flags()
	fs.SortFlags = false

	enums := map[string]*enumFlag{}
	enum := func(name, short, def, usage string, choices ...string) {
		e := &enumFlag{value: def, choices: choices}
		fs.VarP(e, name, short, usage)
		enums[name] = e
	}

	fs.String("config-file", "", "Path to a YAML, TOML, or JSON config file, keyed by option name")

	/* Admin */
	enum("verbosity", "v", "error", "log verbosity. Does not affect final output", "none", "error", "info", "debug")
	fs.String("admin-addr", ":8081", "Listen address for the admin port eg 127.0.0.1:8081")

	/* Network options */
	fs.StringP("addr", "a", ":8080", "Listen address eg 0.0.0.0:8080")
	fs.Duration("timeout", 60*time.Second, "Timeout for each of request reading and response writing (the TLS handshake counts as reading)")
	fs.Duration("handle-timeout", 10*time.Second, "Timeout for network fetches used to enrich the output, eg OIDC. 0 means no limit")
	fs.Bool("http-11", false, "Force http/1.1 (disallow TLS ALPN negotiation of http2)")

	/* Response options */
	fs.IntP("status", "s", 200, "HTTP status code to return")
	enum("response-format", "f", "text", "HTTP response body format", "none", "text", "json", "xml")
	fs.BoolP("passthrough-auto", "P", false, "Proxy request to the URL in the received request")
	fs.StringP("passthrough-url", "p", "", "Proxy request to given URL")

	/* TLS and validation */
	fs.StringP("cert", "c", "", "Path to TLS server certificate. Setting this implies serving https")
	fs.StringP("key", "k", "", "Path to TLS server key. Setting this implies serving https")
	enum("self-signed-tls", "K", "off", "Generate and present a self-signed TLS certificate? No flag / -K=off: plaintext. -K: TLS with RSA certs. -K=foo TLS with $foo certs", "off", "rsa", "ecdsa", "ed25519", "mldsa")
	fs.Lookup("self-signed-tls").NoOptDefVal = "rsa"
	fs.StringP("ca", "C", "", "Path to TLS client CA certificate")
	fs.StringP("jwt-validate-key", "j", "", "Path to a [JWK[S],PEM]-encoded (determined by file extension) [rsa,ecdsa,ed25519,mldsa] public key used to validate JWTs")

	/* Output options */
	enum("output", "o", "auto", "Log output format", "auto", "pretty", "text", "json")
	fs.BoolP("connection", "l", false, "Print summary of connection (eg TCP) information")
	fs.BoolP("connection-full", "L", false, "Print all connection (eg TCP) information")
	fs.BoolP("negotiation", "n", false, "Print transport (eg TLS) setup negotiation summary, notable the SNI ServerName being requested")
	fs.BoolP("negotiation-full", "N", false, "Print transport (eg TLS) setup negotiation values, ie what both sides offer to support")
	fs.BoolP("tls", "t", false, "Print important agreed TLS parameters")
	fs.BoolP("tls-full", "T", false, "Print all agreed TLS parameters")
	fs.BoolP("head", "m", false, "Print important HTTP request metadata")
	fs.BoolP("head-full", "M", false, "Print all HTTP request metadata")
	fs.BoolP("body", "b", false, "Print truncated HTTP request body")
	fs.BoolP("body-full", "B", false, "Print full HTTP request body")
	fs.BoolP("response", "r", false, "Print summary of HTTP response")
	fs.BoolP("response-full", "R", false, "Print full information about HTTP response")
	enum("timestamps", "", "abs", "Print timestamps: abs (UTC time of day), rel (seconds, to 1µs, since the connection was accepted, not since each request started), or none", "abs", "rel", "none")

	v := viper.New()
	if err := v.BindPFlags(fs); err != nil {
		return nil, err
	}
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	if err := cmd.Execute(); err != nil {
		return nil, err
	}
	if !ran {
		return nil, nil
	}

	if path := v.GetString("config-file"); path != "" {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("reading config file: %w", err)
		}
		for _, key := range v.AllKeys() {
			if fs.Lookup(key) == nil {
				return nil, fmt.Errorf("unknown option %q in config file %s", key, path)
			}
		}
	}

	// Flag values were checked as they were parsed; this catches environment variables and config file values
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(enums)) {
		e := enums[name]
		if val := v.GetString(name); !slices.Contains(e.choices, val) {
			errs = append(errs, fmt.Errorf("invalid value %q for %s: must be one of %s", val, name, strings.Join(e.choices, ", ")))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	var opts options
	if err := v.Unmarshal(&opts); err != nil {
		return nil, err
	}
	opts.isSet = v.IsSet

	return &opts, nil
}
