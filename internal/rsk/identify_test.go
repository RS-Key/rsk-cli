// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"errors"
	"testing"

	"github.com/telesma-app/ctap/transport/ctaphid"
)

type winkKey struct {
	*fakeKey
	name  string
	mute  bool  // does not advertise wink
	busy  error // OpenHID fails
	err   error
	winks int
}

func (k *winkKey) InitResponse() ctaphid.InitResponse {
	if k.mute {
		return ctaphid.InitResponse{}
	}

	return k.fakeKey.InitResponse()
}

func (k *winkKey) Wink(context.Context) error {
	k.winks++
	return k.err
}

func TestIdentify(t *testing.T) {
	refusal := &ctaphid.ErrorResponse{}

	for name, tc := range map[string]struct {
		keys  []*winkKey
		args  []string
		code  int
		out   string
		winks []int
	}{
		"every key": {
			keys: []*winkKey{{name: "A"}, {name: "B"}}, winks: []int{1, 1},
			out: "1. A [s] — winking now 👀\n2. B [s] — winking now 👀\n",
		},
		"repeat": {keys: []*winkKey{{name: "A"}}, args: []string{"--repeat", "3"}, winks: []int{3}, out: "1. A [s] — winking now 👀\n"},
		"no indicator": {
			keys: []*winkKey{{name: "A", mute: true}, {name: "B"}}, winks: []int{0, 1},
			out: "1. A [s] — no indicator (does not advertise wink)\n2. B [s] — winking now 👀\n",
		},
		"only keys without an indicator": {
			keys: []*winkKey{{name: "A", mute: true}}, code: 1, winks: []int{0},
			out: "1. A [s] — no indicator (does not advertise wink)\n",
		},
		"refused": {
			keys: []*winkKey{{name: "A", err: refusal}, {name: "B"}}, winks: []int{1, 1},
			out: "1. A [s] — refused CTAPHID_WINK\n2. B [s] — winking now 👀\n",
		},
		"silent": {
			keys: []*winkKey{{name: "A", err: context.DeadlineExceeded}, {name: "B"}}, winks: []int{1, 1},
			out: "1. A [s] — unreachable (context deadline exceeded)\n2. B [s] — winking now 👀\n",
		},
		"cannot be opened": {
			keys: []*winkKey{{name: "A", busy: errors.New("in use")}, {name: "B"}}, winks: []int{0, 1},
			out: "1. A [s] — unreachable (in use)\n2. B [s] — winking now 👀\n",
		},
		"no key":   {code: 1},
		"no winks": {keys: []*winkKey{{name: "A"}}, args: []string{"--repeat", "0"}, code: 1, winks: []int{0}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.ListHID = func(context.Context) ([]hidInfo, error) {
				var out []hidInfo
				for i, k := range tc.keys {
					out = append(out, hidInfo{Path: string(rune('0' + i)), Product: &k.name, Serial: new("s")})
				}

				return out, nil
			}
			h.OpenHID = func(_ context.Context, path string) (fidoTransport, error) {
				k := tc.keys[path[0]-'0']
				k.fakeKey = newFakeKey(t)

				return k, k.busy
			}
			h.run(t, tc.code, append([]string{"identify"}, tc.args...)...)

			if h.out.String() != tc.out {
				t.Errorf("stdout = %q, want %q", h.out, tc.out)
			}

			for i, k := range tc.keys {
				if k.winks != tc.winks[i] {
					t.Errorf("%s winked %d times, want %d", k.name, k.winks, tc.winks[i])
				}
			}
		})
	}
}
