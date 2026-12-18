// Copyright 2018-2026 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package uatest

import "testing"

func TestAddress(t *testing.T) {
	for endpoint, want := range map[string]string{
		"opc.tcp://localhost:48400":      "localhost:48400",
		"opc.tcp://localhost":            "localhost:4840",
		"opc.tcp://localhost/some/path":  "localhost:4840",
		"opc.tcp://[::1]:48400":          "[::1]:48400",
		"opc.tcp://[::1]":                "[::1]:4840",
		"opc.tcp://10.0.0.1:4841/server": "10.0.0.1:4841",
	} {
		if got, err := address(endpoint); err != nil || got != want {
			t.Errorf("address(%q) = %q, %v; want %q", endpoint, got, err, want)
		}
	}
}
