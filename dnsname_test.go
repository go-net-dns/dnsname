// SPDX-License-Identifier: BSD-3-Clause

package dnsname

import (
	"errors"
	"strings"
	"testing"
)

var (
	label63 = strings.Repeat("a", 63)
	name253 = label63 + "." + label63 + "." + label63 + "." + strings.Repeat("a", 61)
)

func TestParseHost(t *testing.T) {
	for _, c := range []struct {
		in, want string
		err      error
	}{
		{"registry.example", "registry.example", nil},
		{"Registry.EXAMPLE", "registry.example", nil},
		{"AZ.az", "az.az", nil},
		{"localhost", "localhost", nil},
		{"3com.example", "3com.example", nil},
		{"a", "a", nil},
		{"a-b.example", "a-b.example", nil},
		{"r3---sn-apo3qvuoxuxbt-j5pe.example", "r3---sn-apo3qvuoxuxbt-j5pe.example", nil},
		{"XN--Strae-Oqa.example", "xn--strae-oqa.example", nil},
		{"127.0.0.1.example", "127.0.0.1.example", nil},
		{label63, label63, nil},
		{name253, name253, nil},

		{"", "", ErrEmpty},
		{"İ.example", "", ErrNotASCII},
		{"ς.example", "", ErrNotASCII},
		{"\x80", "", ErrNotASCII},
		{"example.", "", ErrTrailingDot},
		{name253 + ".", "", ErrTrailingDot},
		{name253 + "a", "", ErrTooLong},
		{".", "", ErrEmptyLabel},
		{"a..", "", ErrEmptyLabel},
		{"a..b", "", ErrEmptyLabel},
		{".a", "", ErrEmptyLabel},
		{label63 + "a", "", ErrLabelLength},
		{"-a.example", "", ErrHyphen},
		{"a-.example", "", ErrHyphen},
		{"a.-", "", ErrHyphen},
		{"a_b.example", "", ErrCharacter},
		{"a b", "", ErrCharacter},
		{"a/b", "", ErrCharacter},
		{"a:443", "", ErrCharacter},
		{"a@b", "", ErrCharacter},
		{"a[b", "", ErrCharacter},
		{"a`b", "", ErrCharacter},
		{"a{b", "", ErrCharacter},
		{"a\x00b", "", ErrCharacter},
		{"a\x7fb", "", ErrCharacter},
		{"::1", "", ErrCharacter},
		{"127.0.0.1", "", ErrNumeric},
		{"127.1", "", ErrNumeric},
		{"2130706433", "", ErrNumeric},
		{"0x7f.1", "", ErrNumeric},
		{"127.0x1", "", ErrNumeric},
		{"a.0X", "", ErrNumeric},
		{"a.0xAf", "", ErrNumeric},
		{"a.09", "", ErrNumeric},
		{"a.0", "", ErrNumeric},
	} {
		got, err := ParseHost(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("ParseHost(%q) = %q, %v; want %q, %v", c.in, got, err, c.want, c.err)
		}
	}
	for _, s := range []string{"a.0xg", "a.1x", "a.0a", "a.x0", "a.1e3", "a.af", "a.0-0"} {
		if _, err := ParseHost(s); err != nil {
			t.Errorf("ParseHost(%q): %v; its last label is not a number", s, err)
		}
	}
}

func TestIsLocalhost(t *testing.T) {
	for in, want := range map[string]bool{
		"localhost":         true,
		"LocalHost":         true,
		"localhost.":        true,
		"a.localhost":       true,
		"a.b.LOCALHOST.":    true,
		"":                  false,
		"localhost..":       false,
		"notlocalhost":      false,
		"localhost.example": false,
		"localho\u017ft":    false,
		"127.0.0.1":         false,
	} {
		if got := IsLocalhost(in); got != want {
			t.Errorf("IsLocalhost(%q) = %v, want %v", in, got, want)
		}
	}
}

// Both labels need their underscore.
func TestParseServiceUnderscores(t *testing.T) {
	for _, in := range []string{"example.com", "https.tcp.example.com", "_https.tcp.example.com", "https._tcp.example.com"} {
		if got, err := ParseService(in); got != (ServiceName{}) || !errors.Is(err, ErrNotService) {
			t.Errorf("ParseService(%q) = %+v, %v; want %v", in, got, err, ErrNotService)
		}
	}
}

func TestParseService(t *testing.T) {
	label62 := label63[1:]
	for _, c := range []struct {
		in   string
		want ServiceName
		err  error
	}{
		{"_https._tcp.example.com", ServiceName{"https", "tcp", "example.com"}, nil},
		{"_HTTPS._Tcp.Example.com", ServiceName{"https", "tcp", "example.com"}, nil},
		{"_x-y._sctp.a", ServiceName{"x-y", "sctp", "a"}, nil},
		{"_" + label62 + "._" + label62 + ".a", ServiceName{label62, label62, "a"}, nil},
		{"_a._b." + name253[6:], ServiceName{"a", "b", name253[6:]}, nil},

		{"", ServiceName{}, ErrNotService},
		{"_https", ServiceName{}, ErrNotService},
		{"_._tcp.example.com", ServiceName{}, ErrEmptyLabel},
		{"_https._.example.com", ServiceName{}, ErrEmptyLabel},
		{"__https._tcp.example.com", ServiceName{}, ErrCharacter},
		{"_https._t/p.example.com", ServiceName{}, ErrCharacter},
		{"_é._tcp.example.com", ServiceName{}, ErrCharacter},
		{"_" + label63 + "._tcp.a", ServiceName{}, ErrLabelLength},
		{"_https._" + label63 + ".a", ServiceName{}, ErrLabelLength},
		{"_https._tcp", ServiceName{}, ErrEmpty},
		{"_https._tcp.", ServiceName{}, ErrEmpty},
		{"_https._tcp.example.com.", ServiceName{}, ErrTrailingDot},
		{"_https._tcp.127.0.0.1", ServiceName{}, ErrNumeric},
		{"_a._b." + name253[5:], ServiceName{}, ErrTooLong},
	} {
		got, err := ParseService(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("ParseService(%q) = %+v, %v; want %+v, %v", c.in, got, err, c.want, c.err)
		}
	}

	const want = "_https._tcp.example.com"
	if got := (ServiceName{"https", "tcp", "example.com"}).String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func FuzzParseHost(f *testing.F) {
	for _, s := range []string{"Registry.example", "127.1", "a.0x", "a..b", "xn--a", "a.", "é", name253} {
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
		if len(got) != len(s) || !strings.EqualFold(got, s) || len(got) > MaxLength {
			t.Fatalf("ParseHost(%q) = %q", s, got)
		}
		for i := 0; i < len(got); i++ {
			if !strings.Contains("abcdefghijklmnopqrstuvwxyz0123456789-.", got[i:i+1]) {
				t.Fatalf("ParseHost(%q) = %q, which holds %q", s, got, got[i])
			}
		}
		if again, err := ParseHost(got); err != nil || again != got {
			t.Fatalf("ParseHost is not stable: %q then %q, %v", got, again, err)
		}
	})
}

func FuzzParseService(f *testing.F) {
	for _, s := range []string{"_https._tcp.Example.com", "_a._b", "_._.", "a._tcp.b", "__a._b.c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ParseService(s)
		if err != nil {
			if got != (ServiceName{}) {
				t.Fatalf("ParseService(%q) returned %+v with an error", s, got)
			}
			return
		}
		if got.String() != strings.ToLower(s) {
			t.Fatalf("ParseService(%q).String() = %q", s, got.String())
		}
		if again, err := ParseService(got.String()); err != nil || again != got {
			t.Fatalf("ParseService is not stable: %+v then %+v, %v", got, again, err)
		}
	})
}

func BenchmarkParseHost(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseHost("registry.cloud.example.com"); err != nil {
			b.Fatal(err)
		}
	}
}
