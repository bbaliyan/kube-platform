# kube-platform

[![CI](https://github.com/bbaliyan/kube-platform/actions/workflows/tiers.yaml/badge.svg?branch=main)](https://github.com/bbaliyan/kube-platform/actions/workflows/tiers.yaml?query=branch%3Amain)

Turns a bare RKE2 cluster into one you can run real applications on. Point
Argo CD at it and it installs, and keeps in sync, everything an app expects
to already be there.

## What you get

| Need | Provided by | Installed |
|---|---|---|
| Networking, load balancers | Cilium (kube-proxy replacement, node IPAM LB) | always |
| Network flow visibility | Hubble | `hubbleEnabled` |
| AWS credentials from a pod's own identity, not the node role | Projected service account tokens (see "Pod identity on AWS") | `awsPodIdentity.enabled`, AWS only |
| Keeping pods away from the EC2 metadata service | Cilium policy (see "Block the instance metadata service") | `imdsGuard.enabled`, AWS only |
| Ingress | Traefik | always |
| Wildcard certificate, routes to the UIs | cert-manager, Traefik | `clusterFqdnSuffix` |
| Certificates | cert-manager and its CSI driver: self-signed, your own CA, or ACME* | always |
| Trusting an internal CA | trust-manager, distributing your CA to every namespace | `trustedCaPemB64` |
| Secrets | External Secrets, reading Vault, AWS SSM or Azure Key Vault | store: `secretStoreType` |
| Private git repos | Argo CD repo credentials from that store; trust for a git server with an internal CA | `secretStoreType`; `trustedCaPemB64` + `argocdTlsCertHostname` |
| Storage | AWS EBS, democratic-csi (TrueNAS iSCSI/NFS), Proxmox VE disks (see "Proxmox storage"), local-path, Longhorn (not tested on a real cluster, see its [values](platform/storage-provisioner/longhorn/values.yaml)) | `storageProvisioners` |
| S3-compatible object storage | RustFS, one replica on one block volume | `rustfsEnabled` |
| Single sign-on (OIDC) with declared users | Keycloak and its Postgres | `keycloak.enabled` |
| Metrics, dashboards, alerts | Prometheus, Grafana, Alertmanager | always |
| Logs | Loki, collected by Alloy | always |
| Node autoscaling | cluster-autoscaler on AWS, with the cloud controller manager | `clusterAutoscalerEnabled` |
| DNS records | external-dns, publishing `DNSEndpoint` objects to Route53 | `externalDnsEnabled` |
| Kubernetes upgrades | system-upgrade-controller and RKE2 upgrade Plans | always |
| OS update status | pending updates and reboots per node, as metrics | always |
| Cluster UI | Headlamp, plus Argo CD's | always |
| Scheduling priority | `platform` and `workload-critical` PriorityClasses | always |
| GitOps | Argo CD, managing itself | always |

### HTTP to HTTPS

With `clusterFqdnSuffix` set, every route to a UI is HTTPS only. Traefik also
listens on port 80, so a request to `http://argocd.<suffix>` has no route and gets
a bare 404. The `ingress-routes` chart adds one route on the `web` entry point
that sends any request to the same address on HTTPS (`307`, not cached by
browsers).

- It has the lowest priority. A more specific route on port 80 still wins, for
  example a cert-manager HTTP-01 solver or a webhook that must stay on HTTP. The
  platform's own ACME issuer uses DNS-01, so no platform certificate needs port 80.
- Set `httpToHttpsRedirect: false` when TLS ends before Traefik. A load
  balancer that forwards plain HTTP to port 80 would otherwise loop.
- To make the redirect permanent (`308`), set `httpRedirect.permanent: true` in
  the `ingress-routes` chart. Browsers then remember it.
- An HTTP client that follows the redirect has already sent its first request in
  clear text. Use `https://` in scripts and tools.

### Traefik access log

Traefik writes one JSON line per request to its stdout, and the log collector
ships it with the other pod logs. Headers and query parameters are dropped,
because they carry the Authorization header, webhook tokens and OAuth codes.
Only the `User-Agent` header is kept. The path stays, so a token in the path
of a URL reaches the log. Set `traefikAccessLog: false` to turn the
log off.

\* `certMode: acme` uses Let's Encrypt (or any ACME CA, `acmeServer`) with
Cloudflare DNS-01. Set `acmeEmail`, and either `acmeCloudflareTokenRef`
(with `secretStoreType`) to fetch the Cloudflare token from the secret
store, or create the Secret `cloudflare-api-token` (key `api-token`) in
`cert-manager` yourself.

\* `certMode: selfsigned` makes `platform-issuer` sign with a CA that lasts
10 years. The CA key does not rotate, so one CA certificate verifies every
leaf the issuer signs, now and after each renewal. To trust it, read the
public certificate and give it to the client:
`kubectl -n cert-manager get secret platform-ca -o jsonpath='{.data.ca\.crt}' | base64 -d`.
Trust the CA, not a leaf.

Every switch is a parameter on the root Application; `bootstrap/values.yaml`
lists them all.

## S3 storage

RustFS is an S3-compatible object store. With `rustfsEnabled`, the platform runs
one RustFS pod with one data volume. The image is pinned by digest.

Set these values:

1. `rustfsStorageClassName`: a block StorageClass, for example one that a
   democratic-csi iSCSI provisioner creates. The platform does not name it.
2. `rustfsSecretStoreName`: the External Secrets store that holds the root keys.
3. `rustfsCredentialsRemoteKey`: one entry in that store with the properties
   `access-key` and `secret-key`. No key is committed to this repo.

`rustfsBuckets` is empty by default. Create the bucket by hand, for example
`substrate-snapshots`, with any S3 client and the root keys. The image can create
buckets and set a rule that aborts unfinished multipart uploads after 1 day.
But RustFS 1.0.6 bundles `rc` 0.1.37, which has no `bucket public-access-block`
command. The start script then refuses to run and the pod restarts in a loop.
Set `rustfsBuckets` to a list of `{name: ...}` only when the pinned image bundles
`rc` 0.1.38 or later. Public access is then blocked on every bucket. Until then,
no bucket has a public access block, and no bucket has the multipart rule unless
you set it by hand.

There is no object expiry. A suspended actor can rest for months, so an expiry
rule could delete state that is still needed. Orphaned snapshot objects
(agent-substrate issue 610) need a cleanup that the Substrate repo will document,
not a blanket expiry.

The image is RustFS 1.0.6. The kind overlay of agent-substrate tests 1.0.3.

The S3 endpoint inside the cluster is `http://rustfs.rustfs.svc:9000`. Each
consumer creates its own access key in RustFS and reads it from its own secret.
The console is on port 9001 of the same Service. No route is created for it.

### Limits

- A single-volume RustFS cannot grow in place. The size is fixed when the claim
  is created. Do not resize the claim. To get more space, create a new store on a
  bigger volume, copy the objects to it, and move the consumers.
- There is one replica. While the pod restarts or the volume is detached, the
  store is not available.
- Changing `rustfsBuckets` restarts the pod, because the buckets are set up at
  start. Removing a bucket from the list does not delete it.

### Back up with ZFS snapshots

The platform does not take backups. If the block volume is a ZFS volume on the
storage host, back it up there:

1. Take a ZFS snapshot of the volume on a schedule, for example every hour.
   Keep the last 24 and one a day for 14 days.
2. Copy the snapshots to a second pool or host.
3. To restore, clone a snapshot to a new volume and bind a new claim to it.

A snapshot is crash-consistent: it holds the volume as it was at one moment,
like a power cut. Verify a restore before you rely on it.

## Proxmox storage

The `proxmox-csi` storage provisioner makes each volume as a disk on a Proxmox VE
storage and attaches it to the VM of the node that runs the pod. It is the
[Proxmox CSI plugin](https://github.com/sergelogvinov/proxmox-csi-plugin),
installed in `kube-system`. A cluster gets it only with a `storageProvisioners`
entry. It makes only the StorageClasses that the entry names.

The examples use these made-up names. Replace them with your own.

| Name | Meaning |
|---|---|
| `pve-lab` | Region: a name for the Proxmox cluster |
| `pve1` | Proxmox node that runs the VMs |
| `k8s-app`, `k8s-media` | Proxmox storage IDs, and the StorageClasses on them |
| `cluster-a` | Kubernetes cluster, and the Proxmox pool of its VMs |

### Order

The platform installs its later components only after this Application is
Healthy. Without the node labels it waits. Without the Secret it fails, see
"Create the Secret".

1. Before `tofu apply`: prepare Proxmox VE, add the entry and the override file
   for the disks, and give the cluster the Secret and the node labels. With
   kube-compute, create the pool first and set `pool_id`, which puts each VM in
   it.
2. `tofu apply`.
3. After it: label the nodes that have no labels, and check.

### 1. Prepare Proxmox VE

- The plugin needs a Proxmox cluster. Make a cluster of one node with
  `pvecm create pve-lab`.
- Never give a VM the ID 9999. All disks are named `vm-9999-...`, so Proxmox
  takes that VM as their owner, and destroying it can delete every volume.
- Each VM needs the SCSI controller `VirtIO SCSI single` or `VirtIO SCSI`.
- The name of each VM must begin with the Kubernetes node name. It is usually
  the same name.
- Make one storage for each class. Do not use a storage that holds the disks of
  other VMs: the token below can delete every disk on it.

Run these commands one time on a Proxmox node. `tank` is a ZFS pool. `101,102`
are the VMs of the cluster: leave out the `pveum pool modify` line if the tool
that makes the VMs sets their pool.

```sh
zfs create tank/k8s-app
zfs create tank/k8s-media
pvesm add zfspool k8s-app --pool tank/k8s-app --content images --sparse 1
pvesm add zfspool k8s-media --pool tank/k8s-media --content images --sparse 1
pveum role add K8SCSI --privs "VM.Audit VM.Config.Disk Datastore.Allocate Datastore.AllocateSpace Datastore.Audit"
pveum user add cluster-a-csi@pve
pveum user token add cluster-a-csi@pve csi --privsep 1
pveum pool add cluster-a
pveum pool modify cluster-a --vms 101,102
for path in /pool/cluster-a /storage/k8s-app /storage/k8s-media; do
  pveum acl modify "$path" --users cluster-a-csi@pve --roles K8SCSI
  pveum acl modify "$path" --tokens 'cluster-a-csi@pve!csi' --roles K8SCSI
done
```

Without `--sparse 1`, each claim reserves its full size on the pool.

The token command shows the token secret one time. No right on `/` is needed.
Proxmox checks only `/storage/<storage>` when the plugin makes a disk, although
the disk name `vm-9999-pvc-...` names a VM that does not exist.

Proxmox removes a destroyed VM from its pool. After you rebuild a VM, add it
again, or let the tool that makes the VM set the pool.

Terraform and OpenTofu must ignore the disks of these VMs. Without this line, an
apply detaches the volumes from the VM. Proxmox keeps the data of a detached
disk, but a running pod loses its disk:

```hcl
lifecycle {
  ignore_changes = [disk]
}
```

kube-compute declares the VM inside its module. Generate an override file, such
as `disk_override.tf`, in the directory of the module `proxmox-control-plane`
(resource `control_plane`) and of `proxmox-node-pool` (resource `worker`), for
example with a Terragrunt `generate` block. It replaces the whole list, so repeat
the entries of the module. Compare them at each upgrade of kube-compute:

```hcl
resource "proxmox_virtual_environment_vm" "control_plane" {
  lifecycle {
    ignore_changes = [
      clone,
      initialization[0].user_data_file_id,
      initialization[0].vendor_data_file_id,
      initialization[0].network_data_file_id,
      disk,
    ]
  }
}
```

Terraform then also ignores later changes to the OS disk, such as its size.

### 2. Label the nodes

Each node needs two labels before the plugin can start. With kube-compute, set
them in `extra_node_labels` (for control-plane nodes from
[kube-compute#177](https://github.com/bbaliyan/kube-compute/pull/177)). With
RKE2, set them with `node-label` in `config.yaml`, which applies when the node
first registers. On a running node, use `kubectl label node`.

| Label | Value |
|---|---|
| `topology.kubernetes.io/region` | The `region` of the Secret, for example `pve-lab` |
| `topology.kubernetes.io/zone` | The Proxmox node that runs the VM, for example `pve1`, in the same case |

If you change a label later, restart the DaemonSet
`proxmox-csi-plugin-node-spc`.

The plugin finds the VM of a node by its name and its SMBIOS UUID. You can name
the VM instead with the node annotation `proxmox.sinextra.dev/instance-id: "101"`.

### 3. Create the Secret

The Secret `proxmox-csi-config` in `kube-system` holds the key `config.yaml`.
The token is never a value of the platform, and the chart refuses one.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: proxmox-csi-config
  namespace: kube-system
stringData:
  config.yaml: |
    clusters:
      - url: https://pve1.example.com:8006/api2/json
        insecure: false
        token_id: "cluster-a-csi@pve!csi"
        token_secret: "<token secret>"
        region: pve-lab
```

The controller reads the Secret only when it starts. After you change it, run
`kubectl -n kube-system rollout restart deploy/proxmox-csi-plugin-controller`.

Have the Secret there from the first boot. Without it the controller is Degraded
after 10 minutes and the sync of the `platform` Application fails. Argo CD stops
retrying a few minutes later, and the later components are not installed, even
after the Secret exists. With kube-compute, put the Secret in
`extra_server_manifests`, a manifest that RKE2 applies itself. The token is then
in the Terraform state and in the first-boot file of the server, so encrypt the
state.

Do not fill this Secret from a secret store that the platform itself creates.

If the sync has failed, create the Secret and then start the sync again:

```sh
kubectl -n argocd patch application platform --type merge \
  -p '{"operation":{"sync":{"syncOptions":["CreateNamespace=true"]}}}'
```

Proxmox uses a self-signed certificate by default. In a lab, `insecure: true`
skips the check. The token then goes over a connection that nothing verifies.
The better way is to give the controller the CA: put `/etc/pve/pve-root-ca.pem`
in a ConfigMap `proxmox-ca` in `kube-system`, add
`ca_file: /etc/pve-ca/pve-root-ca.pem` to the cluster above, use a name from the
certificate in `url`, and add this to the entry:

```yaml
proxmox-csi-plugin:
  extraVolumes:
    - name: proxmox-ca
      configMap: {name: proxmox-ca}
  extraVolumeMounts:
    - {name: proxmox-ca, mountPath: /etc/pve-ca, readOnly: true}
```

### 4. Add the entry

```yaml
storageProvisioners:
  - name: proxmox
    type: proxmox-csi
    # Only while the platform branch of the cluster does not have the chart.
    # Remove it once `stable` has the chart:
    # revision: <commit of main>
    helmValues:
      proxmox-csi-plugin:
        storageClass:
          - name: k8s-app
            storage: k8s-app
            fstype: ext4
            cache: none
            ssd: true
            annotations:
              storageclass.kubernetes.io/is-default-class: "true"
          - name: k8s-media
            storage: k8s-media
            fstype: ext4
            cache: none
            extraParameters:
              discard: "on"
```

| Key of a class | Meaning |
|---|---|
| `storage` | Proxmox storage ID. Required. |
| `fstype` | `ext4` (default) or `xfs`. |
| `cache` | Disk cache of QEMU. `none` suits ZFS, which has its own cache. |
| `ssd` | `true` for a storage on SSD: the disk shows as an SSD and passes discard. |
| `extraParameters.discard` | `"on"` lets a thin storage without `ssd` get deleted blocks back. |
| `reclaimPolicy` | `Delete` (default) or `Retain`. |

Deleted blocks return to the storage only when `fstrim` runs: the plugin runs it
when it unmounts a volume, or run it on the node.

Each class binds a volume when a pod uses it (`WaitForFirstConsumer`) and allows
expansion. Make at most one class the default, and do not also run `local-path`
with its default class. One cluster takes one `proxmox-csi` entry.

Kubernetes does not change the parameters of a StorageClass. To change one,
delete the class, and Argo CD makes it again. Argo CD does not delete a class
that you remove from the entry. Existing volumes stay as they are.

**With `Delete`, deleting the claim deletes the disk and its data.** `Retain`
keeps the volume and the disk until you remove them yourself.

### 5. Check it

```sh
kubectl -n kube-system get pods -l app.kubernetes.io/name=proxmox-csi-plugin
kubectl get storageclass
kubectl get csinode -o jsonpath='{.items[*].spec.drivers[*].name}'
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: proxmox-test, namespace: default}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: k8s-app
  resources: {requests: {storage: 1Gi}}
---
apiVersion: v1
kind: Pod
metadata: {name: proxmox-test, namespace: default}
spec:
  restartPolicy: Never
  containers:
    - name: write
      image: docker.io/library/busybox:1.38.0
      command: [sh, -c, "echo ok > /data/test && cat /data/test"]
      volumeMounts: [{name: data, mountPath: /data}]
  volumes:
    - name: data
      persistentVolumeClaim: {claimName: proxmox-test}
EOF
kubectl -n default wait --for=jsonpath='{.status.phase}'=Succeeded pod/proxmox-test --timeout=5m
kubectl -n default delete pod/proxmox-test pvc/proxmox-test
```

After the last command, the disk must be gone from the storage.

| Sign | Cause |
|---|---|
| Controller pod in `ContainerCreating` | The Secret is missing. |
| Node pod in `CrashLoopBackOff`, log names the region | The node has no labels. |
| Claim pending, event says not enough free storage | The controller cannot read the storage: look at its log for the URL, token, ACL or region. |

### Limits

- A disk on local storage, for example `zfspool`, stays on one Proxmox node.
  Its pod can run only on VMs there.
- A volume is `ReadWriteOnce`. The platform installs no snapshots: Proxmox
  allows the copy call they need only to `root@pam`.
- A node takes 24 volumes. The node label
  `csi.proxmox.sinextra.dev/max-volume-attachments` changes it, up to 30. The
  SCSI slots are shared with the other disks of the VM.
- A volume grows only while a pod uses it.
- The platform does not back up volumes. A backup of the VM leaves them out.
- Two Kubernetes clusters can use one Proxmox storage, each with its own user and
  token: disk names are unique. They are not isolated. Each token can delete
  every disk of that storage. Use one storage for each cluster to prevent it.
- Destroying a cluster leaves its disks on the storage.

### SELinux

The plugin container is privileged. On a node with SELinux enforcing, its two
sidecars cannot use its sockets as `container_t`, and the upstream chart has no
value for that. So this chart runs them as `spc_t` in the DaemonSet
`proxmox-csi-plugin-node-spc`. The upstream DaemonSet
`proxmox-csi-plugin-node` stays with no pods. RKE2 needs `selinux: true`, as on
every enforcing node, so that it labels the volumes for the pods. No SELinux
setting of the plugin is needed.

## Sign-in with Keycloak

With `keycloak.enabled`, the platform runs Keycloak with a small Postgres and one
realm. The issuer is `https://<host>/realms/<realm>`.

```yaml
# platform values of the cluster
keycloak:
  enabled: true
```

Declare the users and clients in `platform-values/keycloak.yaml`, under the
workloads path of the workloads repo (see [Where a cluster sets the
values](#where-a-cluster-sets-the-values)). A merge there reaches a running
cluster at the next sync.

```yaml
# platform-values/keycloak.yaml
database:
  storageClassName: local-path
users:
  - {name: alice, email: alice@example.com, groups: [platform-viewers]}
clients:
  - clientId: example-app
    redirectUris: [https://app.example.com/callback]
    postLogoutRedirectUris: [https://app.example.com/]
    secretNamespace: example-app
```

| Platform value | Meaning |
|---|---|
| `keycloak.host` | Public host name. Default `sso.<clusterFqdnSuffix>`. Traefik's default certificate must cover it. |
| `keycloak.realm` | Realm name. Default `platform`. Not `master`. |
| `keycloak.helmValues` | The values of the file above, for a cluster with no workloads repo. They win over the file. |

| Value in the file | Meaning |
|---|---|
| `database.storageClassName` | StorageClass of the database volume. Required. |
| `database.storageSize` | Size of that volume. Default `2Gi`. |
| `users` | `{name, email, groups, firstName, lastName, enabled}`. `name` and `email` are required. |
| `clients` | `{clientId, redirectUris, postLogoutRedirectUris, secretNamespace}`. `clientId` and `redirectUris` are required. |

User names, client IDs and the realm name hold only lower case letters, digits and
dashes. In a redirect URI, a `*` is allowed only as the last path segment, for
example `https://app.example.com/*`.

- External Secrets generates every password and client secret in the cluster.
  Nothing secret is in values or Git.
- [keycloak-config-cli](https://github.com/adorsys/keycloak-config-cli) applies
  the realm after each sync. It cannot delete users, so a small script in the same
  Job deletes each user who left the values.
- Each client gets the claim `groups` in its tokens. Map groups to roles in the
  service.
- Only the realm and its static files are public. The admin console and the
  `master` realm are not. See [Administer Keycloak](#administer-keycloak).
- Each workload that signs users in must resolve the host and trust the CA of its
  certificate.

### Argo CD sign-in

```yaml
keycloak:
  argocd:
    adminGroup: platform-admins        # the default
    readOnlyGroup: platform-viewers   # the default
```

While one of the two groups is set, Argo CD shows the button "Log in via Keycloak".
It needs `clusterFqdnSuffix`. The platform adds the client `argocd`, so do not
declare a client with that name.

| Value | Meaning |
|---|---|
| `keycloak.argocd.adminGroup` | Group with the Argo CD role `admin`. |
| `keycloak.argocd.readOnlyGroup` | Group with the role `readonly`. |
| `keycloak.issuerCa` | CA that verifies `https://<host>`. Empty follows `certMode`. `public` or a base64 PEM when another certificate serves the host. |

- A user in neither group can sign in but sees nothing.
- The local `admin` account still works.
- Argo CD renews the 5 minute token of Keycloak while the Keycloak session lasts.
- Sign-out also ends the Keycloak session.
- The pods of Argo CD must resolve `keycloak.host` and reach it on port 443.
- trust-manager copies the public CA certificate to the ConfigMap
  `keycloak-issuer-ca`. `argocd-server` trusts it next to the public CAs.
- If sign-in fails with `certificate signed by unknown authority` just after you
  turn it on, restart `argocd-server`.
- The platform sets `url`, `oidc.config`, `policy.default`, `scopes` and
  `policy.keycloak.csv`. These win over `platform-values/argocd.yaml`.
  `argocdExtraConfigs` wins over them. Your own `policy.csv` still applies.
- With a private CA, the platform also sets `server.env`, `server.volumes` and
  `server.volumeMounts`. A list of yours in that file is replaced.
- Sign-in with `argocd login --sso` is not set up.

Dex is not installed. It runs only when `argocdExtraConfigs` sets
`cm."dex.config"`. A `dex.config` in `platform-values/argocd.yaml` does not turn
it on.

### Grafana sign-in

```yaml
keycloak:
  grafana:
    adminGroup: platform-admins     # the default
    viewerGroup: platform-viewers  # the default
```

While one of the two groups is set, Grafana shows the button "Sign in with Keycloak".
It needs `clusterFqdnSuffix`. The platform adds the client `grafana`, so do not
declare a client with that name.

| Value | Meaning |
|---|---|
| `keycloak.grafana.adminGroup` | Group with the Grafana role `Admin`. |
| `keycloak.grafana.viewerGroup` | Group with the role `Viewer`. |

- Grafana refuses a user in neither group.
- The local `admin` account still works. Do not name a Keycloak user `admin`.
- Sign-out also ends the Keycloak session.
- The Grafana pod must resolve `keycloak.host` and reach it on port 443.
- With a private CA, Grafana verifies the host with the ConfigMap
  `keycloak-issuer-ca`, which trust-manager copies.
- `grafanaIni` in the observability values wins over these settings.
- Grafana reads the client secret at its start. If the secret changes, restart
  Grafana.

### The client secret

The Secret `keycloak-client-<clientId>` in the namespace `secretNamespace` holds
`client-id` and `client-secret`. The platform creates the namespace if it does not
exist. That namespace can read only this one Secret of the `keycloak` namespace.
Without `secretNamespace`, the secret stays in the `keycloak` namespace.

### Read the first password of a user

1. Run `kubectl -n keycloak get secret keycloak-user-<name> -o jsonpath='{.data.password}' | base64 -d`.
2. Give the password to the user over a safe channel.

The user must set a new password at the first sign-in. A later sync does not
change it. The Secret still holds the first password, which then no longer works.

### Add, block or remove a user

- To add a user, add an entry to `users` in the file. The user can sign in after
  the sync.
- To block a user, set `enabled: false`. The user keeps the password.
- To remove a user, delete the entry. The sync deletes the account. If you add
  the name again, it is a new account with a new first password.

The platform deletes only accounts that it declared. An account that you made by
hand stays.

If `users` is empty but declared accounts exist, the sync fails and
deletes nothing. So you cannot remove the last user: set `enabled: false` instead.

### Administer Keycloak

There is no admin web console. The platform publishes only the paths that sign-in
needs. To administer Keycloak, use `kcadm.sh` in the Keycloak pod.

Warning: do not delete the user `admin` of the `master` realm, and do not change
its password. The realm Job signs in with it.

To reset the password of a user:

1. Run `kubectl -n keycloak exec -it deploy/keycloak -- bash` to open a shell in the pod.
2. Run this command to sign in as `admin`:
   `/opt/keycloak/bin/kcadm.sh config credentials --config /tmp/kcadm --server http://localhost:8080 --realm master --user admin --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"`
3. Run this command with the realm and the name of the user:
   `/opt/keycloak/bin/kcadm.sh set-password --config /tmp/kcadm -r <realm> --username <name> --temporary`
4. Enter the new temporary password at the prompt.

The user must set a new password at the next sign-in.

### A rebuild of the cluster

A rebuilt cluster has a new database and new Secrets. Every password that a user
set is lost. Each user gets a new first password, and each client gets a new
secret.

### Turn it off

If you set `keycloak.enabled: false`, the platform removes Keycloak, its database
server and its route. The database volume claim and the Secrets `keycloak-db` and
`keycloak-admin` stay, so you can turn it on again with the same accounts and the
passwords that users set.

The other Secrets are removed and made new when you turn it on. If a user had not
signed in yet, reset the password of that user.

To delete the data too, delete the `keycloak` namespace.

## How it works

`bootstrap/` is a Helm chart of Argo CD Applications, one per component.
Upstream charts come in at pinned versions; anything this repo adds lives in
`platform/`.

`main` deploys to nothing by default. Clusters follow `stable`, a branch that
only the promote workflow moves. A commit reaches `stable` after a 7-day soak,
a security gate, a review of risky manifest changes and the owner's approval.
A change therefore reaches a cluster 7 to 14 days after it merges. A security
fix can use the fast path, which skips the soak but not the gates or the
approval. The exception is the RKE2 upgrade Plans, which each cluster syncs by
hand. See "Using stable".

This is why Renovate can wait only 1 day and automerge leaf apps. An automerge
puts a change on `main`, and `main` runs nowhere unless a consumer chooses it.
The 1-day wait limits PR churn from chart repositories that publish several
releases a day. The 7-day soak of `stable` gives others time to find a bad release before a
cluster runs it.

## Using it

Clusters built with [kube-compute](https://github.com/bbaliyan/kube-compute)
get the root Application automatically. To write one by hand, copy the
closest example from `ci/clusters/`. It must also load
`platform/platform-versions/values.yaml`, as they do.

## Using stable

`stable` is the branch that clusters follow. The example clusters in
`ci/clusters/` and the default `platformRevision` in `bootstrap/values.yaml`
use it. This section is for people who run the platform. `ci/README.md`
describes the promote workflow.

### What the contract guarantees

- Only the promote workflow moves `stable`. A ruleset blocks every other push,
  force-push and deletion.
- Every commit on `stable` passed the CI tiers, the security gate and the
  manifest-risk review, and the owner approved it. Each commit was on `main`
  for at least 7 days, unless the owner used the fast path with a written
  reason. The fast path skips only the soak.
- Every promotion publishes one release, `stable-YYYYMMDD`. A second promotion
  on the same day gets the suffix `-2`. The release cannot be changed after
  it is published.
- The release holds `promotion-record.json`, `manifest-risk.json` and
  `manifest-risk.md`. GitHub signs an attestation for the record. The record
  lists every image with its digest, every chart with its version and digest,
  what the scan could not see, and the scan result.

The contract does not promise that `stable` has no vulnerabilities. A finding
with no fix is published as known and does not block. The manifests name
images by tag, so an upstream tag can change after review. The daily watch
workflow compares the record with what the registries serve now.

### Verify a promotion

If you do not use the `gh` CLI yet, install it and sign in first.

1. Find the newest release: `gh release view --repo bbaliyan/kube-platform --json tagName --jq .tagName`.
2. Download its record. Replace `stable-YYYYMMDD` with the tag from step 1.

   ```sh
   gh release download stable-YYYYMMDD --repo bbaliyan/kube-platform --pattern promotion-record.json
   ```

3. Verify the attestation of the record.

   ```sh
   gh attestation verify promotion-record.json \
     --repo bbaliyan/kube-platform \
     --signer-workflow bbaliyan/kube-platform/.github/workflows/promote.yaml \
     --source-ref refs/heads/main \
     --cert-oidc-issuer https://token.actions.githubusercontent.com
   ```

4. If the command fails, do not trust the record. Open an issue.
5. Read the commit of the record: `jq -r .commit promotion-record.json`.
6. Read the commit of `stable`: `git ls-remote https://github.com/bbaliyan/kube-platform refs/heads/stable`.
7. If the two commits differ, repeat from step 1. If they still differ, open an issue.

The workflow runs the same command on the record of the current `stable` before
every promotion.

### Read the promotion record

Run the commands in the directory that holds `promotion-record.json`.

1. Show the verdict and the counts: `jq '.scan | {verdict, scannedAt, baselineCommit, counts}' promotion-record.json`.
2. Verify that `verdict` is `pass`. A record with another verdict was not promoted.
3. List the findings: `jq '.scan.findings[]' promotion-record.json`. They are all the HIGH and CRITICAL findings, and any finding on the CISA Known Exploited Vulnerabilities list.
4. Read the `status` of each finding. A promoted record has no `blocking` finding.
5. If the status is `known`, the finding has no fix yet, or the previous `stable` already had it.
6. If the status is `ignored`, the owner accepted it in `ci/security-gate.trivyignore`, with a reason and an expiry date.
7. List what the scan could not see: `jq '.notScanned' promotion-record.json`.
8. List the images: `jq -r '.images[] | .reference + " " + .digest' promotion-record.json`.

The record shows the state at the time of promotion. A vulnerability found
later is not in it.

### Read the known vulnerabilities issue

The issue "Known vulnerabilities in stable" lists the vulnerabilities in the
current `stable` as found today. The daily watch workflow creates and updates
it. Nobody should edit it by hand.

1. Open the issues of the repository and search for "Known vulnerabilities in stable".
2. Read the list. It updates after each daily run.
3. If a finding affects an image you run, open an issue. Say which one.

The same workflow opens a separate priority issue if an upstream image or
chart no longer matches the record, if a finding is on the CISA Known Exploited
Vulnerabilities list, or if `stable` is more than 21 days behind `main`.

### Follow main on purpose

You can point a cluster at `main`. A merge then reaches it within minutes.

You give up:

- the 7-day soak, so a new upstream release can reach you on the day Renovate
  merges it;
- the security gate and the manifest-risk review, so a change that adds a
  hook, a privileged container or a wildcard role reaches you unreviewed;
- the promotion record, so no signed list says what you run;
- the rolling vulnerability issue, which describes `stable` and not `main`.

To follow `main`:

1. If a tool such as kube-compute renders the root `platform` Application, change its input and render again. Otherwise open the Application.
2. Set `targetRevision` to `main` on both sources.
3. Set the parameter `platformRevision` to `main`.
4. Apply the change.

Set all three together. A mix would take the root from one branch and the
child Applications from the other.

### If stable looks wrong

If `stable` breaks a cluster, or a record does not match what you see, open an
issue in this repository. The owner has a runbook in the planning hub.

## Observability storage

Each observability component has its own volume size, storage class and
retention. Every value is optional. The defaults are shown below.

| Key | Default | Meaning |
|---|---|---|
| `prometheus.retention` | `7d` | How long Prometheus keeps metrics. |
| `prometheus.retentionSize` | empty | Size limit. Prometheus drops its oldest data above it. Empty means no limit. |
| `prometheus.storage.size` | `20Gi` | Prometheus volume size. |
| `alertmanager.storage.size` | `2Gi` | Alertmanager volume size. |
| `grafana.storage.size` | `5Gi` | Grafana volume size. |
| `loki.retention` | `72h` | How long Loki keeps logs. |
| `loki.storage.size` | `10Gi` | Loki volume size. |
| `<component>.storage.storageClassName` | empty | Storage class of that component. Empty uses the top-level `storageClassName`. |

IOPS and throughput belong to the StorageClass, not to this chart. Define
the classes you need in the cluster and name one per component.

Set `retention` and `retentionSize` together. Prometheus drops data when
either limit is reached.

### Where a cluster sets the values

If the cluster has a workloads repo, put the values in
`platform-values/observability.yaml` under the workloads path. For the path
`clusters/a`, the file is `clusters/a/platform-values/observability.yaml`.
Each cluster of one repo then has its own values.

The same file at the root of the repo is read first. Use it for values that
all clusters of the repo share. The file under the workloads path wins. A map
merges key by key, and a list is replaced.

Warning: the `workloads` Application reads a path without `Chart.yaml` or
`kustomization.yaml` as plain manifests, and it would apply the values file.
Use the root file for such a path.

```yaml
prometheus:
  retention: 30d
  retentionSize: 34GB
  storage: {size: 40Gi, storageClassName: fast}
loki:
  retention: 168h
  storage: {size: 20Gi}
```

A push to that repo changes the values. No Terraform run is needed.

- The file accepts only the keys in the table, plus the other documented
  keys in `platform/observability/values.yaml`. `values.schema.json` rejects
  any other key. A bad file makes the `observability` sync fail. Argo CD
  does not ignore it. CI runs the same check against sample files.
- If the file is missing, the Application renders with the defaults.
- Argo CD must be able to read the workloads repo. If the repo is private,
  add a repository credential. If Argo CD cannot reach the repo, the
  `observability` sync fails, even when the file does not exist.
- `observabilityExtraHelmValues` overrides the file. Argo CD gives
  `valuesObject` priority over `valueFiles`.
- The file is read only when kube-compute passes `workloadsRepoURL`. The
  bootstrap chart then adds the workloads repo as a second source named
  `workloads`. It sets `ignoreMissingValueFiles: true` on the chart source.
  Without a workloads repo there is no second source.

The channel is generic: `platform-values/<component>.yaml`. The
`observability`, `argocd` and `keycloak` components use it today, and each
reads both places.

### Set Argo CD values from the workloads repo

A cluster with a workloads repo can set Argo CD's own configuration in
`platform-values/argocd.yaml`, for example single sign-on. The `argocd`
Application reads the file as a Helm values file for the `argo-cd` chart, so
the keys are the chart's, such as `configs.cm` and `configs.rbac`.

```yaml
configs:
  cm:
    url: https://argocd.example.com
    oidc.config: |
      name: Google
      issuer: https://accounts.google.com
      clientID: $argocd-google-oauth:clientID
      clientSecret: $argocd-google-oauth:clientSecret
  rbac:
    scopes: "[email]"
    policy.csv: |
      g, admin@example.com, role:admin
```

- Keep client secrets in a Secret in the `argocd` namespace. Label it
  `app.kubernetes.io/part-of=argocd`, and refer to it as `$<secret>:<key>`.
- `argocdExtraConfigs` overrides the file, and both override the defaults of
  this chart.
- If the file is missing, the Application renders as before.
- A cluster without a workloads repo is unchanged.
- Argo CD reads the workloads repo to render its own Application. If the repo
  credential breaks, the `argocd` Application cannot sync, but the running
  Argo CD keeps working. Keep the local `admin` account enabled as a way in.

### Resize a volume

A size increase needs `allowVolumeExpansion: true` on the StorageClass.

- Grafana: the claim expands in place.
- Prometheus and Alertmanager: the operator expands the claims.
- Loki: Kubernetes does not let a StatefulSet change its volume template.
  Follow the steps below.

Warning: in step 4, you must delete only the StatefulSet. Use
`--cascade=orphan`. Without it, the pod stops.

To grow the Loki volume:

1. Raise `loki.storage.size` in Git.
2. Verify that Argo CD shows the `loki` Application out of sync.
3. Patch the existing claim to the new size:
   `kubectl -n loki patch pvc storage-loki-0 -p '{"spec":{"resources":{"requests":{"storage":"20Gi"}}}}'`
4. Delete only the StatefulSet: `kubectl -n loki delete statefulset loki --cascade=orphan`
5. Verify that the claim shows the new size: `kubectl -n loki get pvc storage-loki-0`
6. Sync the `loki` Application. Argo CD recreates the StatefulSet with the new size.

### Loki retention and the claim

Loki deletes logs older than `loki.retention`. The platform turns on the
compactor's retention for this. A cluster that kept all its logs before
starts deleting logs older than the retention on its next sync.

Loki keeps its volume when the StatefulSet is scaled to 0 or deleted.

### Dropping unused metrics

The API server alone can be half of all series in Prometheus. Most of them
are histogram buckets that no stock rule or dashboard reads. Two keys under
`prometheus` drop series before they are stored. Both are optional.

| Key | Default | Meaning |
|---|---|---|
| `prometheus.dropUnusedControlPlaneMetrics` | `false` | If `true`, drops the series that no stock rule or dashboard uses. |
| `prometheus.extraDropMetrics` | `[]` | A list of regexes of metric names to drop, on top of the preset. |

Both keys apply to the same four components: the API server, etcd, the
controller manager and the scheduler. They add a `drop` rule to the
`metricRelabelings` of each component's ServiceMonitor. The chart's own
default rules stay in place. The preset lists are in
`platform/observability/drop-unused-control-plane-metrics.yaml`.

Prometheus anchors each regex on both ends. `apiserver_.*` drops every name
that starts with `apiserver_`. `apiserver_request` drops nothing.

The preset drops the `_bucket` series of the API server and etcd request
durations. The cluster then has no latency percentiles for them. The
`_sum` and `_count` series stay, so averages still work. The preset keeps
`apiserver_request_sli_duration_seconds` and `apiserver_request_total`,
which the stock alerts and dashboards use.

The preset also drops the Go runtime and process families (`go_gc_*`,
`go_memstats_*`, `process_open_*` and similar) and many informer, workqueue
and `rest_client` families of those four components. A custom dashboard or
rule on them shows no data.

The preset does not cover Cilium. It does not cover the unused `_bucket`
series of kubelet, Grafana, Argo CD, Prometheus, the operator and
Alertmanager either.

Warning: a dashboard or rule you write later can use a dropped metric. It
then shows no data. Verify the metric names against the preset first.

Warning: the platform joins all regexes with `|` into one rule per
component. A regex such as `up`, `.*` or `apiserver_request_total` silently
disables control-plane alerts (`KubeAPIDown`, the SLO burn alerts) and
dashboards. The render fails on a regex that does not compile. Verify that
each regex matches only the names you want to drop before you set it.

To turn it on, add this to `platform-values/observability.yaml`:

```yaml
prometheus:
  dropUnusedControlPlaneMetrics: true
  extraDropMetrics:
    - etcd_request_duration_seconds_(sum|count)
```

CI renders the platform with the preset on. It then collects every metric
name in the rendered PrometheusRules and dashboards, including this repo's
own. It fails if a preset regex matches one of them. A chart upgrade that
starts to use a dropped metric fails in CI before it reaches a cluster. The
check cannot see rules and dashboards that a cluster adds, or dashboards
that Grafana downloads at start.

## Pod identity on AWS

By default, platform pods that call AWS use the node role through the EC2
metadata service. `awsPodIdentity` gives each of them its own role instead. The
pod gets a signed token for its service account and exchanges it with AWS STS.
No webhook is involved. The platform puts the token and the environment into
each workload's chart values.

The switch is off by default and changes nothing until you set it. The cluster
must also serve the issuer that the roles trust. kube-compute's `aws-cluster`
module sets that up and fills in these values.

| Value | Meaning |
|---|---|
| `awsPodIdentity.enabled` | The switch. Default `false` |
| `awsPodIdentity.roles.ebsCsi` | Role ARN for the EBS CSI controller (`kube-system/ebs-csi-controller-sa`) |
| `awsPodIdentity.roles.clusterAutoscaler` | Role ARN for cluster-autoscaler (`cluster-autoscaler/cluster-autoscaler-aws-cluster-autoscaler`) |
| `awsPodIdentity.roles.externalDns` | Role ARN for external-dns (`external-dns/external-dns`) |
| `awsPodIdentity.roles.externalSecrets` | Role ARN for External Secrets (`external-secrets/external-secrets`) |

Each role is optional. A workload with an empty role keeps using the node role.
`awsRegion` must be set when the switch is on.

What each role changes:

- EBS CSI: the controller gets the token and `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`
  and `AWS_REGION`. The node pods read the instance data from the Kubernetes
  Node object (`metadataSources: kubernetes`) instead of the metadata service.
  Each node must have a provider ID and the zone, region and instance-type labels.
- cluster-autoscaler and external-dns: the pod gets the token and the same variables.
- External Secrets: the controller's service account carries the role. The
  `aws-ssm` secret stores use `auth.jwt.serviceAccountRef` to assume it.

The trust policy of each role must name the service account in the table and
the audience `sts.amazonaws.com`.

External Secrets adds the audience `sts.amazonaws.com` to its token by itself, so the stores do not set it. The region of the secret store (`secretStoreRegion`, default `awsRegion`) must match the region the role uses.

## Block the instance metadata service

On AWS, each node serves its user data and its node role credentials at
`169.254.169.254`. The user data of a server node holds the cluster join token.
Any pod that reaches that address can read both. The nodes keep the metadata
hop limit at 3, so pods can reach the service through the pod network.

`imdsGuard` adds a `CiliumClusterwideNetworkPolicy` named `imds-guard`. It
blocks `169.254.169.254` for every pod outside `imdsGuard.allowedNamespaces`
and changes no other traffic. It renders only when `awsRegion` is set. Pods on
the host network are not Cilium endpoints, so the policy never blocks them. The
cloud controller manager and Cilium itself run there.

| Default allowed namespace | Uses the service for |
|---|---|
| `kube-system` | EBS CSI controller (credentials, region) and node (instance ID, zone) |
| `external-secrets` | the `aws-ssm` secret store (credentials) |
| `cluster-autoscaler` | credentials |
| `external-dns` | credentials |

Know these limits before you enable it:

- A pod in an allowed namespace can still read the user data and the
  credentials. Keep the list small, and allow only namespaces you trust.
- The block is all or nothing. A Cilium deny rule cannot match an HTTP path, so
  the policy cannot block `/latest/user-data` alone.
- A blocked request gets no answer. An AWS SDK in a blocked pod waits for a
  timeout before it tries its next credential source.
- Setting `imdsGuard.allowedNamespaces` replaces the whole default list.

### Enable the guard

You need the `hubble` CLI. These steps observe the metadata traffic first, so
the policy blocks nothing that the cluster needs.

1. If `hubbleEnabled` is false on the cluster, set it to `true` and let Argo CD
   sync.
2. Run `kubectl -n kube-system port-forward svc/hubble-relay 4245:80` and keep
   it running.
3. Run `hubble observe --server localhost:4245 --follow --to-ip 169.254.169.254 --output json > imds-flows.json`.
4. Keep the command running for at least 3 days. If the cluster runs weekly
   jobs, keep it running for 7 days.
5. Run `jq -r '.flow.source.namespace // "host network"' imds-flows.json | sort | uniq -c`.
6. For each namespace in the output, decide if its pods must use the service.
7. If a namespace must use the service, add it to `imdsGuard.allowedNamespaces`
   with the default namespaces that the cluster runs.
8. Set `imdsGuard.enabled: true` in the cluster's platform values. If
   `awsRegion` is not set, set it too.
9. Apply the values and let Argo CD sync.
10. Run `kubectl run imds-test --rm -it --restart=Never --image=curlimages/curl -- curl -m 5 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token`.
11. Verify that the command times out.
12. Verify that the ExternalSecrets are ready, a new EBS volume claim binds and
    the autoscaler logs no AWS errors.
13. Run `hubble observe --server localhost:4245 --verdict DROPPED --to-ip 169.254.169.254`
    and verify that no pod that needs the service is in the output.

### Roll back the guard

1. Set `imdsGuard.enabled: false` in the cluster's platform values.
2. Apply the values. Argo CD prunes the policy on its next sync.

If pods fail and you cannot wait for an apply, remove the policy by hand.

> **Warning:** The root `platform` Application heals itself and puts the
> policy back. Turn off its automated sync first.

1. Run `argocd app set platform --sync-policy none`.
2. Run `kubectl delete ciliumclusterwidenetworkpolicy imds-guard`.
3. Set `imdsGuard.enabled: false` in the cluster's platform values and apply them.
4. Run `argocd app set platform --sync-policy automated --self-heal --auto-prune`.

## Upgrading

Versions are pinned in `platform/platform-versions/values.yaml`, in the
Applications' `targetRevision` (under `bootstrap/templates/` and
`platform/observability/templates/`), in `Chart.yaml` files, and as image
tags in values files and manifests under `platform/`. Renovate opens the
PRs; merging one upgrades every cluster.

For RKE2 itself, after merging, run `argocd app sync system-upgrade-plans`
on each cluster when you want it upgraded. A new RKE2 minor also needs the
kind node image (`kindNodeVersion` in `ci/e2e/versions.yaml`) on the
same minor, or `make test-integration` fails.

## CI

Every PR and every commit to `main` is checked on GitHub's runners:

- **render**: renders the platform for each example cluster in
  `ci/clusters/`, validates it against Kubernetes and CRD schemas, and
  comments on the PR what it changes on each.
- **dropped metrics**: part of the same job. It fails if the metric drop
  preset matches a metric that a rule or dashboard uses. See "Dropping
  unused metrics".
- **e2e**: deploys the platform to a kind cluster and checks that every
  Application syncs and turns Healthy, every pod is ready, Argo CD answers
  through Traefik, and the platform's own Prometheus has no alert, scrape
  target or rule in trouble.

The badge above is `main`'s status. Each run's summary page shows the state
of every Application and Prometheus's alerts, and on a PR the rendered
diff. A failed e2e run uploads kind's logs as an artifact. See
[ci/README.md](ci/README.md) for details.
