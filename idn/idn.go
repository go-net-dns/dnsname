// SPDX-License-Identifier: BSD-3-Clause

// Package idn checks the internationalised labels of a host name.
//
// It is apart from dnsname because it links the Unicode tables of
// golang.org/x/net/idna.
package idn

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-net-dns/dnsname"
	"golang.org/x/net/idna"
)

// ErrNotCanonical is returned for an xn-- label that does not decode, or that
// idna.Lookup refuses once decoded.
var ErrNotCanonical = errors.New("an xn-- label is not the canonical form of an internationalised label")

// ParseHost is dnsname.ParseHost, and also refuses a name with an xn-- label
// that is malformed or not canonical: one that does not decode, or that
// decodes to a label whose own xn-- form is different.
//
// The characters allowed are those of the idna.Lookup profile, which are more
// than RFC 5891 section 5.4 allows: symbols such as the snowman of xn--n3h are
// accepted.
//
// Each label is checked alone. The rule of RFC 5893 that ties the labels of a
// name with right-to-left text to one another is not enforced.
func ParseHost(name string) (string, error) {
	host, err := dnsname.ParseHost(name)
	if err != nil {
		return "", err
	}
	for label := range strings.SplitSeq(host, ".") {
		// Only these labels: idna also refuses ASCII labels that are in use,
		// such as r3---sn-apo3qvuoxuxbt-j5pe.
		if !strings.HasPrefix(label, "xn--") {
			continue
		}
		// ToUnicode refuses a decoded label that is not in its mapped form, so
		// one it accepts encodes back to the same label. FuzzParseHost checks it.
		if _, err := idna.Lookup.ToUnicode(label); err != nil {
			return "", fmt.Errorf("%w: %q", ErrNotCanonical, label)
		}
	}
	return host, nil
}
