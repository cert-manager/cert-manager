# Controller classes

These examples show how to run more than one cert-manager controller in a
cluster. See the [design](../../../design/20261126.controller-class.md) for the
details.

A controller started with `--controller-class=team-a` (or `controllerClass:
team-a` in the config file) only reconciles resources with the label
`cert-manager.io/controller-class: team-a`. A controller without a controller
class only reconciles resources without this label. This is the default, so
existing installations are not affected.

The label is needed on every resource that a controller should reconcile:
Issuers, ClusterIssuers, Certificates, CertificateRequests that are created by
hand or by other tools, CertificateSigningRequests, and Ingresses, Gateways or
ListenerSets that use the certificate-shim annotations. cert-manager copies the
label to the resources it creates itself.

## Files

- [`values-team-a.yaml`](values-team-a.yaml): Helm values for a second
  controller with the class `team-a`, installed next to the default release.
- [`team-a.yaml`](team-a.yaml): an Issuer, a CA, a Certificate and an Ingress
  for the `team-a` controller.

## Install a second controller

Install cert-manager as usual. This release has no controller class:

```bash
helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
  --namespace cert-manager --create-namespace \
  --set crds.enabled=true
```

Install a second release with the class `team-a`. It reuses the CRDs and the
cainjector of the first release:

```bash
helm install cert-manager-team-a oci://quay.io/jetstack/charts/cert-manager \
  --namespace cert-manager-team-a --create-namespace \
  --values values-team-a.yaml
```

The second release also runs its own webhook, because the chart can not
disable it. Both webhooks validate the same resources in the same way.

Create the resources of team A:

```bash
kubectl apply -f team-a.yaml
```

Only the `team-a` controller reconciles them. The CertificateRequests it
creates have the same label:

```bash
kubectl get certificates,certificaterequests -n team-a \
  -L cert-manager.io/controller-class
```

## Move existing resources to a new controller

You can move resources from the default controller to a controller with a class
without downtime, and without issuing new certificates.

1. Upgrade cert-manager to a version that supports controller classes.
   Nothing changes, because no resource has the label.

2. Install the second controller, as shown above. It does not reconcile
   anything yet.

3. Label the Issuers that should move. Label the existing Issuer instead of
   creating a copy: a Certificate that moves to an Issuer with another name is
   issued again.

   ```bash
   kubectl label issuer -n team-a --all cert-manager.io/controller-class=team-a
   ```

4. Check that the Certificates are Ready, so that no issuance is in progress:

   ```bash
   kubectl get certificates -n team-a
   ```

   Then label the Certificates, and the Ingresses or Gateways that create
   Certificates. Label both: the new controller does not see an unlabelled
   Certificate, and the certificate-shim retries until both are labelled.

   ```bash
   kubectl label certificate -n team-a --all cert-manager.io/controller-class=team-a
   kubectl label ingress -n team-a --all cert-manager.io/controller-class=team-a
   ```

   The default controller stops reconciling these resources, and the `team-a`
   controller takes over. The Certificates stay Ready.

To move resources back, remove the label in the same order:

```bash
kubectl label issuer -n team-a --all cert-manager.io/controller-class-
kubectl label certificate -n team-a --all cert-manager.io/controller-class-
kubectl label ingress -n team-a --all cert-manager.io/controller-class-
```

A ClusterIssuer can only belong to one class. If more than one class needs the
same ClusterIssuer, create a copy with a new name and the label of the class.
Certificates that move to the copy are issued again.

## Downgrade

A cert-manager version without controller classes reconciles all resources,
including the labelled ones. Remove the extra controllers, or the labels,
before you downgrade the default controller.
