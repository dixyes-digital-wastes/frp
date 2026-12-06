// Copyright 2017 fatedier, fatedier@gmail.com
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

package vhost

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"sync"

	"github.com/fatedier/frp/pkg/util/log"
	"github.com/fatedier/frp/pkg/util/version"
)

var NotFoundPagePath = ""

const maxNotFoundPageBytes = 1 << 20 // 1 MiB

var (
	notFoundPageMu     sync.RWMutex
	notFoundPageLoaded bool
	notFoundPagePath   string
	notFoundPage       []byte
)

const (
	NotFound = `<!DOCTYPE html>
<html>
<head>
<title>Not Found</title>
<style>
    body {
        width: 35em;
        margin: 0 auto;
        font-family: Tahoma, Verdana, Arial, sans-serif;
    }
</style>
</head>
<body>
<h1>The page you requested was not found.</h1>
<p>Sorry, the page you are looking for is currently unavailable.<br/>
Please try again later.</p>
<p>The server is powered by <a href="https://github.com/fatedier/frp">frp</a>.</p>
<p><em>Faithfully yours, frp.</em></p>
</body>
</html>
`
)

func getNotFoundPageContent() []byte {
	path := NotFoundPagePath
	notFoundPageMu.RLock()
	if notFoundPageLoaded && notFoundPagePath == path {
		content := notFoundPage
		notFoundPageMu.RUnlock()
		return content
	}
	notFoundPageMu.RUnlock()

	notFoundPageMu.Lock()
	defer notFoundPageMu.Unlock()
	if notFoundPageLoaded && notFoundPagePath == path {
		return notFoundPage
	}

	content := []byte(NotFound)
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			log.Warnf("read custom 404 page error: %v", err)
		} else {
			buf, readErr := io.ReadAll(io.LimitReader(f, maxNotFoundPageBytes+1))
			_ = f.Close()
			if readErr != nil {
				log.Warnf("read custom 404 page error: %v", readErr)
			} else if len(buf) > maxNotFoundPageBytes {
				log.Warnf("custom 404 page exceeds %d bytes, using default", maxNotFoundPageBytes)
			} else {
				content = buf
			}
		}
	}
	notFoundPage = content
	notFoundPagePath = path
	notFoundPageLoaded = true
	return notFoundPage
}

func NotFoundResponse() *http.Response {
	header := make(http.Header)
	header.Set("server", "frp/"+version.Full())
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")

	content := getNotFoundPageContent()
	res := &http.Response{
		Status:        "Not Found",
		StatusCode:    404,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(content)),
		ContentLength: int64(len(content)),
	}
	return res
}
