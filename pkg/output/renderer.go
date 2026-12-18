package output

import "github.com/mt-inside/http-log/pkg/state"

type RendererOpts struct {
	ConnectionSummary  bool `mapstructure:"connection"`
	ConnectionFull     bool `mapstructure:"connection-full"`
	NegotiationSummary bool `mapstructure:"negotiation"`
	NegotiationFull    bool `mapstructure:"negotiation-full"`
	TLSSummary         bool `mapstructure:"tls"`
	TLSFull            bool `mapstructure:"tls-full"`
	HeadSummary        bool `mapstructure:"head"`
	HeadFull           bool `mapstructure:"head-full"`
	BodySummary        bool `mapstructure:"body"`
	BodyFull           bool `mapstructure:"body-full"`
	ResponseSummary    bool `mapstructure:"response"`
	ResponseFull       bool `mapstructure:"response-full"`

	Timestamps string `mapstructure:"timestamps"`
}

type Renderer interface {
	Output(srvData *state.DaemonData, reqData *state.RequestData, respData *state.ResponseData)

	ListenInfo(d *state.DaemonData)

	// TODO: then start moving things around, eg Hops with connection, HSTS with TLS (is a print-cert thing but that needs the same treatment)
	TransportSummary(d *state.RequestData)
	TransportFull(d *state.RequestData)
	TLSNegSummary(d *state.RequestData)
	TLSNegFull(r *state.RequestData, s *state.DaemonData)
	TLSAgreedSummary(r *state.RequestData, s *state.DaemonData)
	TLSAgreedFull(r *state.RequestData, s *state.DaemonData)
	HeadSummary(d *state.RequestData)
	HeadFull(d *state.RequestData)
	BodySummary(d *state.RequestData)
	BodyFull(d *state.RequestData)
	ResponseSummary(d *state.ResponseData)
	ResponseFull(d *state.ResponseData)
}
