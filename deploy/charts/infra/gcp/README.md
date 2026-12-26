# Cloud DNS infrastructure for cert-manager on GKE

This optional Helm chart configures the Google Cloud identity and IAM grants
used by cert-manager's Cloud DNS DNS-01 solver. It uses
[Config Connector](https://docs.cloud.google.com/config-connector/docs/overview)
to manage a Google service account, a custom DNS role, and IAM grants for named
Cloud DNS zones and one Kubernetes service account.

## Prerequisites

- Config Connector must already be running in the cluster, with authorization
  to reconcile resources in the release namespace. Its Google identity needs
  permissions to manage the custom role, the Google service account when the
  chart creates one, and IAM policies on that account and the named zones.
  Use a Config Connector release that supports `DNSManagedZone` targets in
  `IAMPolicyMember`.
- The GKE cluster running cert-manager must have Workload Identity Federation
  enabled. The IAM, IAM Service Account Credentials, and Cloud DNS APIs must
  be available.
- The Cloud DNS managed zones must already exist. Delegate public DNS to the
  public zone's name servers when using a public ACME server.

## Install

Create `infra-values.yaml` with your Google Cloud project ID and Cloud DNS
managed zone names. Use the managed zone name from Google Cloud for each entry.

```yaml
projectId: dns-example-project
zones:
  - example-public
workloadIdentity:
  namespace: cert-manager
  serviceAccountName: cert-manager
```

If your GKE workload identity pool is in another project, set
`workloadIdentity.projectId` to that project ID. GKE clusters in the
same project share the pool. Use a dedicated namespace and service account name
if clusters in that pool must have distinct workload identities.

Run from the repository root, with an existing Config Connector namespace:

```sh
helm upgrade --install cert-manager-gcp-infra deploy/charts/infra/gcp \
  --namespace config-connector-resources -f infra-values.yaml
kubectl wait --for=condition=Ready --timeout=5m \
  --namespace config-connector-resources \
  iamcustomrole,iamserviceaccount,iampolicymember \
  -l app.kubernetes.io/instance=cert-manager-gcp-infra
helm get notes cert-manager-gcp-infra --namespace config-connector-resources
```

The default Google service account ID is derived from the release name,
namespace, and Google Cloud project. To use an existing dedicated Google
service account in `projectId`, set `googleServiceAccount.create: false` and
`googleServiceAccount.id` to its account ID. Use an account with no other DNS
write grants and manage each grant through a single release.

## Configure cert-manager

Use the controller service account name and GKE annotation printed in the
infra release's notes in your main cert-manager chart values. Install or
upgrade the main chart in `workloadIdentity.namespace`.

```yaml
serviceAccount:
  name: cert-manager
  annotations:
    iam.gke.io/gcp-service-account: GOOGLE_SERVICE_ACCOUNT_EMAIL
```

Create an ACME `ClusterIssuer` with a Cloud DNS solver. This example uses
Let's Encrypt staging. Use the managed zone name in `hostedZoneName` and
its DNS suffix in `selector.dnsZones`.

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-staging
spec:
  acme:
    email: admin@example.com
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    privateKeySecretRef:
      name: letsencrypt-staging-account
    solvers:
      - selector:
          dnsZones:
            - example.com
        dns01:
          cloudDNS:
            project: dns-example-project
            hostedZoneName: example-public
```

For multiple zones, configure a solver for each zone with its own name and DNS
suffix. Explicit zone names let cert-manager skip project-wide zone discovery.
For a namespaced `Issuer`, enable the controller's `--issuer-ambient-credentials`
flag and restrict who can create issuers in that namespace. See the
[Cloud DNS solver documentation](https://cert-manager.io/docs/configuration/acme/dns01/google/)
for ambient credentials and issuer setup.

## IAM scope and cleanup

The custom role allows DNS record reads and changes in the listed zones. Its
definition is in the DNS project, and each grant is attached to an individual
managed zone. Anyone using the solver identity can modify records in those
zones, including records unrelated to ACME. The Workload Identity grant targets
only the Google service account and Kubernetes service account in the values.

Finish or remove pending challenges before uninstalling so cert-manager can
clean up challenge records. Delete the infra release and wait for Config
Connector to remove its `IAMPolicyMember` objects:

```sh
helm uninstall cert-manager-gcp-infra --namespace config-connector-resources
kubectl wait --for=delete --timeout=5m --namespace config-connector-resources \
  iampolicymembers.iam.cnrm.cloud.google.com \
  -l app.kubernetes.io/instance=cert-manager-gcp-infra
```

Check the Google service account and each managed zone's IAM policy for the
removed grants. Helm keeps the custom role and the chart-created Google service
account so Config Connector can remove bindings before either IAM object is
deleted. Once the grants are gone and the retained objects are unused, delete
the `IAMCustomRole` and any chart-created `IAMServiceAccount` objects from the
release namespace. Config Connector then deletes the corresponding Google
Cloud resources. Remove the Kubernetes service account annotation and Issuer
when they are no longer needed. Existing zones and service accounts supplied
through values remain under their original management.

## Values

<!-- AUTO-GENERATED -->

#### **projectId** ~ `string`
> Default value:
> ```yaml
> ""
> ```

ID of the Google Cloud project that owns the DNS zones and the Google service account. Required.
#### **zones** ~ `array`
> Default value:
> ```yaml
> []
> ```

Cloud DNS managed zone names in projectId. Supply at least one name. These are Google Cloud resource names, such as example-public, rather than DNS suffixes.
### Google service account

#### **googleServiceAccount.create** ~ `bool`
> Default value:
> ```yaml
> true
> ```

Create a dedicated Google service account for the DNS-01 solver.
#### **googleServiceAccount.id** ~ `string`
> Default value:
> ```yaml
> ""
> ```

Google service account ID without the project or email suffix. The default is derived from the release name, namespace and project. Set this to the ID of an existing dedicated account when create is false.
### GKE Workload Identity Federation

#### **workloadIdentity.projectId** ~ `string`
> Default value:
> ```yaml
> ""
> ```

Project ID of the GKE workload identity pool. Defaults to projectId.
#### **workloadIdentity.namespace** ~ `string`
> Default value:
> ```yaml
> cert-manager
> ```

Namespace of the cert-manager controller's Kubernetes service account.
#### **workloadIdentity.serviceAccountName** ~ `string`
> Default value:
> ```yaml
> cert-manager
> ```

Name of the cert-manager controller's Kubernetes service account.

<!-- /AUTO-GENERATED -->
