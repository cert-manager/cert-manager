# Documentation

The cert-manager documentation can be found on [cert-manager.io](https://cert-manager.io/docs).

## Contributing

If you'd like to make changes or contribute to the documentation, you can find
the source code for the website in the [cert-manager/website](https://github.com/cert-manager/website)
repository.

## ACME rate limits

If the ACME server returns a rate limit problem during Order creation with a future
`Retry-After` header, the Order remains pending and stores the retry deadline in
`status.retryAfter`. The controller waits until that time, including after a
restart once the deadline is stored. If writing status fails, the running
controller keeps the deadline and retries the status write. Rate limit
problems without a usable deadline use the normal Certificate issuance backoff,
including when a CA reports the problem with a 5xx HTTP status. The deadline
applies to the individual Order. Other Orders can still contact the same CA.
