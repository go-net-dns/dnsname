# dnsname

Host and DNS names in Go: normalise, validate and classify them per the RFCs.

```sh
go get github.com/go-net-dns/dnsname
```

```go
host, err := dnsname.ParseHost("Registry.Example") // "registry.example"
_, err = dnsname.ParseHost("bücher.example")       // dnsname.ErrNotASCII
_, err = dnsname.ParseHost("0x7f.1")               // dnsname.ErrNumeric

dnsname.IsLocalhost("app.localhost") // true

srv, err := dnsname.ParseService("_https._tcp.example.com")
// srv.Service == "https", srv.Proto == "tcp", srv.Host == "example.com"
```

## What is a host name here

| Rule | Source |
| --- | --- |
| Letters, digits and hyphens; no hyphen at either end of a label | RFC 952, RFC 1123 §2.1, RFC 5890 §2.3.1 |
| 1 to 63 characters per label, 253 in all | RFC 1035 §2.3.4 |
| ASCII letters compare without case, so the result is in lower case | RFC 1035 §2.3.3 |
| `localhost` and every name under it are local | RFC 6761 §6.3 |
| `_service._proto.host` names an SRV record | RFC 2782 |

`ParseHost` makes three strict choices, so that two programs cannot read the
same name differently:

- **Non-ASCII names are refused, not converted.** Write the `xn--` form.
- **A trailing dot is refused.** Remove it first if you accept absolute names.
- **A name whose last label is a number is refused**, such as `127.1` or
  `0x7f.1`: URL parsers and many resolvers take it for an IPv4 address. Parse
  addresses with `net/netip`.

Underscores are refused in host names. The DNS allows them (RFC 2181 §11), and
some private networks use them, so check your names before you adopt this
package. `ParseService` applies the same rule to the host, so it refuses
`_ldap._tcp.dc._msdcs.example.com`.

`IsLocalhost` does not validate: it is also true for `a..localhost`. Call
`ParseHost` first when the name comes from outside.

A valid name is not a safe one: it can still resolve to a private or loopback
address. Check the address you connect to as well.

## Internationalised names

`dnsname` accepts any `xn--` label made of valid characters, in `ParseHost` and
in `ParseService`. To check that such a label decodes, and is the only way to
write what it decodes to, use the `idn` package, which has the same function:

```go
host, err := idn.ParseHost("xn--bcher-kva.example") // accepted: bücher
_, err = idn.ParseHost("xn--0.example")             // idn.ErrNotCanonical
```

`dnsname` itself uses only the standard library. `idn` links the Unicode tables
of `golang.org/x/net/idna`, and a program pays for them only if it imports `idn`.
It accepts more characters than RFC 5891 §5.4 allows: symbols, such as the
snowman of `xn--n3h`, pass. Labels are checked one by one: the rule of RFC 5893 that ties the labels of a
right-to-left name together is not enforced.

## License

BSD-3-Clause
