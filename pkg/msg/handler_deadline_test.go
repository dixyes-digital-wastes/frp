// Copyright 2026 The frp Authors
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

package msg

import (
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type deadlineReadWriter struct {
	deadlines chan time.Time
	wrote     chan struct{}
	once      sync.Once
}

func (rw *deadlineReadWriter) ReadMsg() (Message, error) {
	return nil, io.EOF
}

func (rw *deadlineReadWriter) ReadMsgInto(Message) error {
	return io.EOF
}

func (rw *deadlineReadWriter) WriteMsg(Message) error {
	rw.once.Do(func() { close(rw.wrote) })
	return nil
}

func (rw *deadlineReadWriter) SetWriteDeadline(deadline time.Time) error {
	rw.deadlines <- deadline
	return nil
}

func TestDispatcherSetsAndClearsWriteDeadline(t *testing.T) {
	rw := &deadlineReadWriter{
		deadlines: make(chan time.Time, 2),
		wrote:     make(chan struct{}),
	}
	d := NewDispatcher(rw)
	go d.sendLoop()
	defer d.stop()

	require.NoError(t, d.Send(&Ping{}))
	select {
	case <-rw.wrote:
	case <-time.After(time.Second):
		t.Fatal("write did not run")
	}

	require.False(t, (<-rw.deadlines).IsZero())
	require.True(t, (<-rw.deadlines).IsZero())
}
