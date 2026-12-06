# Test certificates

For `FakeServer::start_tls`. Throwaway material, valid until 2126:

- `test-ca.pem`: a CA nothing real trusts. Its private key was discarded
  after signing, so it cannot vouch for anything else.
- `server.pem`, `server-key.pem`: a P-256 certificate for `127.0.0.1` and
  `localhost`, signed by that CA, and its key.

Tests use the CA to stand in for a certificate authority the operating
system trusts but Signal's endpoints must not.
