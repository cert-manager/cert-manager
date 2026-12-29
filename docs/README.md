# Documentation

The cert-manager documentation can be found on [cert-manager.io](https://cert-manager.io/docs).

## Contributing

If you'd like to make changes or contribute to the documentation, you can find
the source code for the website in the [cert-manager/website](https://github.com/cert-manager/website)
repository.

## ACME Order recovery

When a Challenge has terminally failed but its ACME Order is still pending,
cert-manager checks the corresponding authorization with the ACME server. If
validation cannot complete, the Order fails so certificate issuance can retry.
If any challenge for that authorization is already processing or valid, the
Order is polled until the server reports a new state or the Order expires.
Scheduled polls use the longer of the Order and pending authorization retry
hints, with a final check at expiry.
An authorization reported as gone (HTTP 410) also allows the Order to fail.
An HTTP 404 during authorization lookup leaves the Order pending and uses
controller backoff, since some ACME servers can return a temporary 404.
An incomplete authorization or an unrecognized status leaves the Order pending
for another lookup. For a pending authorization with no challenge in progress,
the controller checks that the response includes the locally failed challenge
before it terminates the Order.
