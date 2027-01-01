// SPDX-License-Identifier: BSD-3-Clause

// Package dnsname normalises, validates and classifies host names.
//
// The DNS itself accepts any octet in a label (RFC 2181, section 11). Host
// names are narrower: letters, digits and hyphens (RFC 952, RFC 1123 section
// 2.1, and the "LDH label" of RFC 5890 section 2.3.1). This package implements
// the host name rules, and the underscored service names of RFC 2782.
//
// It has no dependency outside the standard library. Checking that an xn--
// label is a well-formed internationalised label needs Unicode tables, and is
// in the idn subpackage.
package dnsname

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxLength is the longest host name, in octets, written without its
	// trailing dot. RFC 1035 allows 255 octets on the wire, two of which are
	// the first label's length and the root label.
	MaxLength = 253
	// MaxLabelLength is the longest label, in octets (RFC 1035 section 2.3.4).
	MaxLabelLength = 63
)

// The reasons for which a name is refused. Test for them with errors.Is.
var (
	ErrEmpty       = errors.New("the name is empty")
	ErrNotASCII    = errors.New("the name is not ASCII: write an internationalised name in its xn-- form")
	ErrTooLong     = errors.New("the name is longer than 253 characters")
	ErrTrailingDot = errors.New("the name ends with a dot")
	ErrEmptyLabel  = errors.New("the name has an empty label")
	ErrLabelLength = errors.New("a label is longer than 63 characters")
	ErrHyphen      = errors.New("a label starts or ends with a hyphen")
	ErrCharacter   = errors.New("a label holds a character other than a letter, a digit or a hyphen")
	ErrNumeric     = errors.New("the last label is a number, so the name reads as an IPv4 address")
	ErrNotService  = errors.New("the name does not start with _service._proto")
)

// ParseHost returns name in lower case, or an error if it is not a host name.
// The returned name is empty when the error is not nil.
//
// It is strict on purpose, so that two programs given the same name cannot
// understand it differently:
//   - a trailing dot is refused; a caller that accepts absolute names removes
//     it first;
//   - a non-ASCII name is refused rather than converted;
//   - a name whose last label is a number, such as 127.1, 0x7f.1 or
//     2130706433, is refused, because the WHATWG URL standard and many
//     resolvers read it as an IPv4 address. Parse addresses with net/netip.
//
// "localhost" is a valid host name: see IsLocalhost.
func ParseHost(name string) (string, error) {
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return "", ErrNotASCII
		}
	}
	switch {
	case name == "":
		return "", ErrEmpty
	case len(name) > 1 && name[len(name)-1] == '.' && name[len(name)-2] != '.':
		return "", ErrTrailingDot
	case len(name) > MaxLength:
		return "", ErrTooLong
	}
	last := ""
	for label := range strings.SplitSeq(name, ".") {
		if err := checkLabel(label); err != nil {
			return "", err
		}
		last = label
	}
	if isNumber(last) {
		return "", ErrNumeric
	}
	return strings.ToLower(name), nil
}

// IsLocalhost reports whether name is "localhost" or falls within
// ".localhost" (RFC 6761 section 6.3). It ignores ASCII case and one trailing
// dot, and does not otherwise validate name. It says nothing of loopback
// addresses such as 127.0.0.1.
func IsLocalhost(name string) bool {
	// Not strings.EqualFold: it folds U+017F, the long s, to "s".
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

// ServiceName is the name of an SRV record: _Service._Proto.Host (RFC 2782).
type ServiceName struct {
	Service string // without its underscore, in lower case: "https"
	Proto   string // without its underscore, in lower case: "tcp"
	Host    string // as ParseHost returns it
}

// ParseService splits the name of an SRV record. RFC 2782 allows any protocol,
// so a caller that supports only some of them checks Proto.
//
// The host follows the rules of ParseHost: a name with an underscore after the
// protocol, such as _ldap._tcp.dc._msdcs.example.com, is refused, and xn--
// labels are not decoded. Pass Host to idn.ParseHost to check them.
func ParseService(name string) (ServiceName, error) {
	service, rest, _ := strings.Cut(name, ".")
	proto, host, _ := strings.Cut(rest, ".")
	if !strings.HasPrefix(service, "_") || !strings.HasPrefix(proto, "_") {
		return ServiceName{}, ErrNotService
	}
	// The underscore counts towards the length of the label, and both labels
	// count towards the length of the name.
	if len(service) > MaxLabelLength || len(proto) > MaxLabelLength {
		return ServiceName{}, ErrLabelLength
	}
	for _, label := range []string{service[1:], proto[1:]} {
		if err := checkLabel(label); err != nil {
			return ServiceName{}, fmt.Errorf("service name: %w", err)
		}
	}
	h, err := ParseHost(host)
	if err != nil {
		return ServiceName{}, fmt.Errorf("host of the service name: %w", err)
	}
	if len(name) > MaxLength {
		return ServiceName{}, ErrTooLong
	}
	return ServiceName{
		Service: strings.ToLower(service[1:]),
		Proto:   strings.ToLower(proto[1:]),
		Host:    h,
	}, nil
}

// String returns the name in the form ParseService reads.
func (s ServiceName) String() string {
	return "_" + s.Service + "._" + s.Proto + "." + s.Host
}

// checkLabel checks an LDH label (RFC 5890 section 2.3.1).
func checkLabel(l string) error {
	switch {
	case l == "":
		return ErrEmptyLabel
	case len(l) > MaxLabelLength:
		return ErrLabelLength
	case strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-"):
		return ErrHyphen
	}
	for i := 0; i < len(l); i++ {
		if b := l[i]; !isDigit(b) && (b|0x20 < 'a' || b|0x20 > 'z') && b != '-' {
			return ErrCharacter
		}
	}
	return nil
}

// isNumber reports whether a last label makes a URL parser read the host as an
// IPv4 address: decimal digits (octal included, even malformed as in "09"), or
// 0x followed by hexadecimal digits, of which there may be none.
func isNumber(l string) bool {
	hex := len(l) >= 2 && l[0] == '0' && l[1]|0x20 == 'x'
	if hex {
		l = l[2:]
	}
	for i := 0; i < len(l); i++ {
		if b := l[i]; !isDigit(b) && !(hex && b|0x20 >= 'a' && b|0x20 <= 'f') {
			return false
		}
	}
	return true
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
