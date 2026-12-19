# Documentation

The cert-manager documentation can be found on [cert-manager.io](https://cert-manager.io/docs).

## Contributing

If you'd like to make changes or contribute to the documentation, you can find
the source code for the website in the [cert-manager/website](https://github.com/cert-manager/website)
repository.

## ACME HTTP retries

The ACME client uses the existing bounded retry policy for unexpected HTTP 405
responses without an ACME problem type. This includes nonce requests, signed
requests, and authorization reads. Retries reuse the bad-nonce backoff budget
of five retries with a maximum three-second delay. Structured ACME error
responses retain their existing handling.
