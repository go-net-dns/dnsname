// SPDX-License-Identifier: BSD-3-Clause

package idn

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-net-dns/dnsname"
	"golang.org/x/net/idna"
)

func TestParseHost(t *testing.T) {
	for _, c := range []struct {
		in, want string
		err      error
	}{
		{"Registry.example", "registry.example", nil},
		{"XN--Bcher-Kva.example", "xn--bcher-kva.example", nil}, // bücher
		{"xn--3xa.example", "xn--3xa.example", nil},             // final sigma, distinct from sigma
		{"xn--4xa.example", "xn--4xa.example", nil},             // sigma
		{"r3---sn-apo3qvuoxuxbt-j5pe.xn--bcher-kva", "r3---sn-apo3qvuoxuxbt-j5pe.xn--bcher-kva", nil},
		{"xn--n3h.example", "xn--n3h.example", nil}, // snowman: documented as accepted

		{"bücher.example", "", dnsname.ErrNotASCII},
		{"xn--a_b.example", "", dnsname.ErrCharacter},
		{"xn--0.example", "", ErrNotCanonical},      // does not decode
		{"xn--abc-.example", "", dnsname.ErrHyphen}, // plain ASCII, encoded
		{"example.xn--999999999", "", ErrNotCanonical},
	} {
		got, err := ParseHost(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("ParseHost(%q) = %q, %v; want %q, %v", c.in, got, err, c.want, c.err)
		}
	}
}

// A label whose decoded form maps to another one is refused: accepting it would
// give one name two spellings.
func TestParseHostRefusesMappedLabel(t *testing.T) {
	for _, u := range []string{"BÜCHER", "ｂücher", "ﬁü"} {
		a, err := idna.Punycode.ToASCII(u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dnsname.ParseHost(a); err != nil {
			t.Fatalf("the encoding of %q, %q, is not a host name: %v", u, a, err)
		}
		if got, err := ParseHost(a); got != "" || !errors.Is(err, ErrNotCanonical) {
			t.Errorf("ParseHost(%q), the encoding of %q, = %q, %v; want %v", a, u, got, err, ErrNotCanonical)
		}
	}
}

func FuzzParseHost(f *testing.F) {
	for _, s := range []string{"xn--bcher-kva.example", "xn--0", "xn--3xa", "a.xn--a", "r3---a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ParseHost(s)
		if err != nil {
			if got != "" {
				t.Fatalf("ParseHost(%q) returned %q with an error", s, got)
			}
			return
		}
		if core, err := dnsname.ParseHost(s); err != nil || core != got {
			t.Fatalf("ParseHost(%q) = %q, but dnsname.ParseHost gives %q, %v", s, got, core, err)
		}
		if again, err := ParseHost(got); err != nil || again != got {
			t.Fatalf("ParseHost is not stable: %q then %q, %v", got, again, err)
		}
		for label := range strings.SplitSeq(got, ".") {
			if !strings.HasPrefix(label, "xn--") {
				continue
			}
			u, err := idna.Lookup.ToUnicode(label)
			if err != nil {
				t.Fatalf("ParseHost(%q) accepted %q, which does not decode: %v", s, label, err)
			}
			if a, err := idna.Lookup.ToASCII(u); err != nil || a != label {
				t.Fatalf("ParseHost(%q) accepted %q, but %q encodes to %q, %v", s, label, u, a, err)
			}
		}
	})
}
