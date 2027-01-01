// SPDX-License-Identifier: BSD-3-Clause

package dnsname

import "testing"

func TestParseHostDoesNotAllocate(t *testing.T) {
	const name = "registry.example.com"
	allocs := testing.AllocsPerRun(100, func() {
		if got, err := ParseHost(name); err != nil || got != name {
			t.Fatalf("ParseHost(%q) = %q, %v", name, got, err)
		}
	})
	if allocs != 0 {
		t.Errorf("ParseHost(%q) makes %v allocations, want 0", name, allocs)
	}
}
