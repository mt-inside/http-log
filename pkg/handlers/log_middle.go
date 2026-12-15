package handlers

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	"github.com/tetratelabs/telemetry"

	"github.com/mt-inside/http-log/internal/ctxt"
	"github.com/mt-inside/http-log/pkg/enricher"
	"github.com/mt-inside/http-log/pkg/extractor"
	"github.com/mt-inside/http-log/pkg/parser"
	"github.com/mt-inside/http-log/pkg/state"
)

// OutputFunc prints everything we know about a request. It must be safe to call concurrently
type OutputFunc func(srvData *state.DaemonData, reqData *state.RequestData, respData *state.ResponseData)

type LogMiddle struct {
	next   http.Handler
	output OutputFunc
}

func NewLogMiddle(
	next http.Handler,
	output OutputFunc,
) http.Handler {
	return &LogMiddle{
		next,
		output,
	}
}

/* This is your main driver func */
func (lm LogMiddle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := log.With(telemetry.KeyValuesFromContext(ctx)...)

	log.Debug("LogMiddle::ServeHTTP()")

	srvData := ctxt.SrvDataFromContext(ctx)

	// The context has the connection's data; make this request's own
	reqData := ctxt.ReqDataFromContext(ctx).ForRequest()
	reqData.HttpRequestNo = ctxt.ConnDataFromContext(ctx).Requests.Add(1) // Also tells ConnState(closed) that this connection's been printed by a request
	respData := state.NewResponseData()
	ctx = ctxt.ReqDataToContext(ctx, reqData)
	ctx = ctxt.RespDataToContext(ctx, respData)
	r = r.WithContext(ctx)

	/* Record request info */

	extractor.HttpRequest(r, srvData, reqData)

	reqData.HttpBody, reqData.HttpBodyErr = io.ReadAll(r.Body)
	reqData.HttpBodyLen = int64(len(reqData.HttpBody))
	reqData.HttpBodyTime = time.Now()
	// Put it back for the action handler, eg passthrough forwards it
	r.Body = io.NopCloser(bytes.NewReader(reqData.HttpBody))

	/* Next - our "action" handler */

	lm.next.ServeHTTP(w, r)

	/* Parse & Enrich */

	// Enrichment can make network fetches, eg OIDC
	if srvData.EnrichTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, srvData.EnrichTimeout)
		defer cancel()
	}
	reqData.HttpHops = parser.Hops(ctx, reqData, srvData)
	reqData.AuthOIDC, _, reqData.AuthJwt, reqData.AuthJwtErr = enricher.OIDCInfo(ctx, reqData)
	if !reqData.AuthOIDC {
		// was no OIDC token, look for "normal" bearer ones
		reqData.AuthJwt, reqData.AuthJwtErr = parser.JWT(ctx, r, srvData.AuthJwtValidateKey)
	}

	/* Print */

	lm.output(srvData, reqData, respData)

	/* Done */
}
