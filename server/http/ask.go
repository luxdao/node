// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/zap-proto/zip"

	"github.com/luxfi/rpc"
)

// Ask reads one typed operation served at [Ops] beneath base: GET base+path,
// with the op's own In as the query, and the reply decoded into out. [zip.Query]
// derives how a list or an id is spelled from In, exactly as the op reads it.
//
// Any status other than 200 is an error carrying the op's own message. A 404 is
// a refusal, never an empty reply: a caller that cannot tell the two apart
// would build state from nothing.
func Ask(ctx context.Context, base, path string, in, out any, options ...rpc.Option) error {
	query, err := zip.Query(in)
	if err != nil {
		return err
	}
	at, err := url.Parse(base + Ops + path)
	if err != nil {
		return err
	}
	opts := rpc.NewOptions(options)
	for name, values := range opts.QueryParams() {
		for _, value := range values {
			if query != "" {
				query += "&"
			}
			query += url.QueryEscape(name) + "=" + url.QueryEscape(value)
		}
	}
	at.RawQuery = query

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
	if err != nil {
		return err
	}
	req.Header = opts.Headers()

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s %s: %s: %s", req.Method, req.URL, resp.Status, said)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
