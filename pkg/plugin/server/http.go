// Copyright 2019 fatedier, fatedier@gmail.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

const (
	httpPluginTimeout          = 10 * time.Second
	maxHTTPPluginResponseBytes = 1 << 20 // 1 MiB
)

type httpPlugin struct {
	options v1.HTTPPluginOptions

	url    string
	client *http.Client
}

func NewHTTPPluginOptions(options v1.HTTPPluginOptions) Plugin {
	rawURL := fmt.Sprintf("%s%s", options.Addr, options.Path)
	lowerURL := strings.ToLower(rawURL)
	if !strings.HasPrefix(lowerURL, "https://") && !strings.HasPrefix(lowerURL, "http://") {
		rawURL = "http://" + rawURL
		lowerURL = "http://" + lowerURL
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	if strings.HasPrefix(lowerURL, "https://") {
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !options.TLSVerifyEnabled(),
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   httpPluginTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &httpPlugin{
		options: options,
		url:     rawURL,
		client:  client,
	}
}

func (p *httpPlugin) Name() string {
	return p.options.Name
}

func (p *httpPlugin) IsSupport(op string) bool {
	return slices.Contains(p.options.Ops, op)
}

func (p *httpPlugin) Handle(ctx context.Context, op string, content any) (*Response, any, error) {
	r := &Request{
		Version: APIVersion,
		Op:      op,
		Content: content,
	}
	var res Response
	res.Content = reflect.New(reflect.TypeOf(content)).Interface()
	if err := p.do(ctx, r, &res); err != nil {
		return nil, nil, err
	}
	if !res.Reject && !res.Unchange && res.Content == nil {
		return nil, nil, fmt.Errorf("plugin [%s] returned null content with unchange=false", p.options.Name)
	}
	return &res, res.Content, nil
}

func (p *httpPlugin) do(ctx context.Context, r *Request, res *Response) error {
	buf, err := json.Marshal(r)
	if err != nil {
		return err
	}
	v := url.Values{}
	v.Set("version", r.Version)
	v.Set("op", r.Op)
	req, err := http.NewRequest("POST", p.url+"?"+v.Encode(), bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req = req.WithContext(ctx)
	req.Header.Set("X-Frp-Reqid", GetReqidFromContext(ctx))
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("do http request error code: %d", resp.StatusCode)
	}
	buf, err = io.ReadAll(io.LimitReader(resp.Body, maxHTTPPluginResponseBytes+1))
	if err != nil {
		return err
	}
	if len(buf) > maxHTTPPluginResponseBytes {
		return fmt.Errorf("plugin response body exceeds %d bytes", maxHTTPPluginResponseBytes)
	}
	return json.Unmarshal(buf, res)
}
