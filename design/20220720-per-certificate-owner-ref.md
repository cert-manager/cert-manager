# Design: Per-Certificate Secret Owner Reference

> 🌟 This design document was originally written by Maël Valais on 20 July 2022 in order to facilitate Denis Romanenko's feature request presented in [#5158](https://github.com/cert-manager/cert-manager/pull/5158).

- [Release Signoff Checklist](#release-signoff-checklist)
- [Summary](#summary)
- [Stories](#stories)
- [Questions](#questions)
- [Proposal](#proposal)
- [Design Details](#design-details)
  - [Test Plan](#test-plan)
  - [Graduation Criteria](#graduation-criteria)
  - [Upgrade / Downgrade Strategy](#upgrade--downgrade-strategy)
  - [Supported Versions](#supported-versions)
- [Alternatives](#alternatives)
<!-- /toc -->

## Release Signoff Checklist

This checklist contains actions which must be completed before a PR implementing this design can be merged.

- [ ] This design doc has been discussed and approved
- [ ] Test plan has been agreed upon and the tests implemented
- [ ] Feature gate status has been agreed upon (whether the new functionality will be placed behind a feature gate or not)
- [ ] Graduation criteria is in place if required (if the new functionality is placed behind a feature gate, how will it graduate between stages)
- [ ] User-facing documentation has been PR-ed against the release branch in [cert-manager/website][]

[cert-manager/website]: https://github.com/cert-manager/website

## Summary

The existing flag `--enable-certificate-owner-ref` allows you to configure cert-manager to delete Secret resources when the associated Certificate is removed.

We propose to introduce a new field, `deletionPolicy`, on the Certificate resource so that users can decide whether or not the Secret resource should be removed.

The field is guarded by the `CertificateDeletionPolicy` feature gate. When the
field is unset, the existing `--enable-certificate-owner-ref` flag continues to
set the default. The proposal to rename that flag is deferred.

## Stories

**Story 1: managed cert-manager installations and "dev" clusters**

[Flant](https://flant.com) manages large multi-tenant Kubernetes clusters. The installation of cert-manager is managed by Flant, and customers cannot edit cert-manager's configuration. Customers have access to a "prod" cluster and a "dev" cluster. On both clusters, Flant uses `--enable-certificate-owner-ref=false` to lower the chance of outages of their managed components such as the ingress controller.

On the "dev" cluster, customers are given long-lived namespaces in which they install and uninstall their applications over and over with random names, including Certificate resources. With hundreds of customers deploying approximately ten times a day to the "dev" cluster, the Secret resources that are left over by cert-manager accumulate (around 10,000 Secret resources after a few months), and the Kubernetes API becomes slow, with people having to wait for 10 seconds to list the secrets in a given namespace.

On the "dev" cluster, Flant could enable `--enable-certificate-owner-ref` and
set `deletionPolicy: Orphan` on Certificates used by its managed components.
On the "prod" cluster, Flant could leave the flag disabled.

**Story 2: short-lived Certificates in a shared namespace**

A developer runs short-lived test environments in a namespace that outlives
each test run. The cluster keeps Secrets by default, and the developer cannot
change the controller flags. Each run creates a Certificate with a dedicated
Secret name. By setting `spec.deletionPolicy: Delete` on that Certificate,
the developer can remove the Certificate at the end of the run and let
Kubernetes clean up its Secret. Long-lived Certificates in the same namespace
continue to use the cluster default.

See [#7041](https://github.com/cert-manager/cert-manager/issues/7041).

## Questions

**Is this feature too niche?**

I think that the user of the Certificate resource should be deciding on the fate of the Secret resource, not the person operating the cert-manager installation.

**Does this require a new controller flag?**

No. The original proposal included `--default-secret-deletion-policy`.
The existing flag already supplies both defaults. Renaming it would require
users to migrate their configuration without changing the behavior.

**Do we intend to add more to `Delete` and `Orphan`?**

No, I don't think there will be another value. The intent of these two values (as opposed to using a boolean) is to make the API more explicit, but a boolean could have done the trick.

**Will `--enable-certificate-owner-ref` be removed?**

This proposal keeps the existing flag.

**Why did we choose `deletionPolicy` over `cleanupPolicy`?**

During the design process, we initially considered using `cleanupPolicy` with
values `[OnDelete|Never]`, but ultimately chose `deletionPolicy` with values
`[Delete|Orphan]` because it is slightly more declarative, and a bit more
familiar to the ecosystem ([Crossplane](https://docs.crossplane.io/v1.20/concepts/managed-resources/#deletionpolicy),
[FluxCD](https://fluxcd.io/flux/components/kustomize/kustomizations/#deletion-policy), and
[External Secrets Operator](https://external-secrets.io/latest/guides/ownership-deletion-policy/#deletion-policy)
all use `deletionPolicy`).

Note that while `deletionPolicy` has a slightly different meaning in Crossplane
(where it works more like finalizers), in cert-manager it simply controls
whether the secret gets deleted along with the certificate without complex
coordination mechanisms.

## Proposal

cert-manager has the ability to set the owner reference field in generated Secret resources.
The option is global, and takes the form of the flag `--enable-certificate-owner-ref` set in
the cert-manager controller Deployment resource.

Let us take an example Certificate resource:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: cert-1
  namespace: ns-1
  uid: 1e0adf8
spec:
  secretName: cert-1
```

When `--enable-certificate-owner-ref` is passed to the cert-manager controller, cert-manager,
when issuing the X.509 certificate, will create a Secret resource that looks like this:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: cert-1
  namespace: ns-1
  ownerReferences:
    - controller: true
      blockOwnerDeletion: true
      uid: 1e0adf8
      name: cert-1
      kind: Certificate
      apiVersion: cert-manager.io/v1
data:
  tls.crt: "..."
  tls.key: "..."
  ca.crt: "..."
```

The proposition is to add a new field `deletionPolicy` to the Certificate resource:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  secretName: cert-1
  deletionPolicy: [Delete|Orphan] # ✨ Can be left empty.
```

The new field `deletionPolicy` has three possible values:

1. When unset, the policy is `Delete` if `--enable-certificate-owner-ref=true` and `Orphan` otherwise.
2. With `Delete`, cert-manager requests an owner reference on the Secret, subject to the annotation check below.
3. With `Orphan`, cert-manager omits its owner reference.

> At first, the proposed field was named `certificateOwnerRef` and was a
> nullable boolean. James Munnelly reminded us that the Kubernetes API
> never uses boolean fields, and instead uses the string type with
> "meaningful values". On top of being more readable, it also makes the
> field extensible.

Changes to the field take effect when the Certificate is next reconciled,
without waiting for renewal. Changing the controller flag has the same
effect on Certificates that inherit the default. Since cert-manager 1.8
([#4888](https://github.com/cert-manager/cert-manager/pull/4888)), Server-Side
Apply removes owner references previously managed by cert-manager when the
policy changes to `Orphan`. References managed by others are left alone.

## Design Details

cert-manager would have to change in a few places.

**Feature gate and admission**

The `CertificateDeletionPolicy` gate is Beta and enabled by default on the
webhook and controller. The webhook leaves an unset field empty so the
controller can apply the current cluster default. With the gate disabled,
the webhook rejects new or changed non-empty policies. Existing policies
can be cleared or left unchanged so that status updates can still proceed.
The controller ignores stored policies and uses the cluster default.
Configure both components consistently.

**PostIssuancePolicyChain**

In [policies.go](https://github.com/cert-manager/cert-manager/blob/master/internal/controller/certificates/policies/policies.go),
cert-manager runs a few sanity checks on the Secret metadata whenever a
Certificate is reconciled outside of an issuance. Two of them,
`SecretOwnerReferenceMismatch` and `SecretOwnerReferenceManagedFieldMismatch`,
check that the owner reference on the Secret resource matches what the
Certificate expects: present when the effective deletion policy is `Delete`,
absent otherwise. A mismatch makes the controller re-apply the Secret metadata
without re-issuing the certificate, which is what makes changes to
`deletionPolicy` and to the default flag take effect immediately.

**Permissions and existing Secrets**

With `Delete`, a Certificate author can cause the deletion of an existing
Secret in the same namespace even if their role does not grant permission to
delete Secrets. Kubernetes garbage collection removes the entire Secret,
including data written by other tools.

The owner reference check skips a Secret if its current
`cert-manager.io/certificate-name` annotation names a different Certificate.
An unannotated Secret passes this check, and issuance can overwrite the
annotation. This check cannot enforce isolation between tenants. Use a
dedicated Secret for each Certificate. Operators relying on restricted
Secret deletion permissions should review the feature gate before upgrading.

### Test Plan

- Unit tests for the changes in the secret manager controller.
- Integration tests (either fake client or envtest) checking various API behaviours.

### Graduation Criteria

Before graduating the field to GA, gather feedback from multi-tenant
installations on the permission implications of `Delete`. Verify that
toggling the gate and changing the policy on existing Certificates preserve
the documented ownership behavior.

### Upgrade / Downgrade Strategy

Existing Certificates without the field keep the controller-wide default.
To prevent per-Certificate overrides during an upgrade, disable
`CertificateDeletionPolicy` on both the controller and webhook.

Before disabling the gate or downgrading, review the cluster default,
clear explicit policies and check the resulting Secret owner references.
A Certificate that used `Orphan` can inherit `Delete` if the controller
runs with `--enable-certificate-owner-ref=true`.

### Supported Versions

This feature will be supported in all the versions of Kubernetes that are supported by cert-manager.

## Alternatives

**CSI driver**

It is possible to use a
[`csi-driver`](https://github.com/cert-manager/csi-driver) to circumvent
the problem of "too many ephemeral Secret resources stored in etcd". Using
a CSI driver, no Secret resource is created, alleviating the issue. Since Flant offers its customers the capability to use Certificate resources,
and wants to keep supporting the Certificate type, switching from Certificate
resources to a CSI driver isn't an option.

**Ad-hoc tool to delete orphaned Secrets**

It would be possible to develop a custom tool that removes Secret resources that aren’t referenced by any Certificate resource, possibly using an annotation.

**Multiple installations of cert-manager**

Another solution would be to install cert-manager twice: once with `--enable-certificate-owner-ref=true`, and the other without. But running multiple instances of cert-manager is not supported.

**Removal of the ephemeral dev namespace**

Flant reported that developers are using long-term dev namespaces, meaning that they can't rely on the removal of the dev namespace in order to have the leftover Secrets removed.
