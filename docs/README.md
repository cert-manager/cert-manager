# Documentation

The cert-manager documentation can be found on [cert-manager.io](https://cert-manager.io/docs).

## Contributing

If you'd like to make changes or contribute to the documentation, you can find
the source code for the website in the [cert-manager/website](https://github.com/cert-manager/website)
repository.

## ACME HTTP retries

The ACME client uses the existing bounded retry policy for unexpected HTTP 405
responses without an ACME problem on GET, HEAD and POST-as-GET requests. This
includes nonce requests and Order and authorization reads. Retries reuse the
bad-nonce backoff budget of five retries with a maximum three-second delay.
Requests that submit an ACME payload and structured ACME errors retain their
existing handling.
