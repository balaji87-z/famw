Certificates for the tests of `famw headers`, which start an HTTPS server on
this machine. scripts/make_test_certificates.py writes them.

  ca.pem          the authority that signed the other three; the tests trust
                  it only while they run
  good.pem        in order, for 127.0.0.1 and localhost, until the year 2126
  expired.pem     ran out at the end of 2020
  wrong-name.pem  in order, but made out to another-host.example

The three server files hold a private key next to the certificate. These keys
are not secrets: they are public on purpose and protect nothing. The key of
the authority was thrown away when the files were made.
