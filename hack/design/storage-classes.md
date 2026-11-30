# Storage classes and Volume objects (ADR 0013)

A **StorageClass** (cluster-scoped, cluster admins) is a named kind of volume. `local` (the host's
own disk) is built in and has no object. Every other class names a driver:

| driver | who provisions | how a host gets it | topology |
|---|---|---|---|
| `juicefs` | the workers' built-in JuiceFS driver (one worker per class) | the driver mounts the volume's folder on the silo's host | global |
| `block` | `block.provisioner`: a provider's controller, in a silo | the provisioner attaches a device; the worker formats it once and mounts it, only if it is under `block.devicePrefix` (K-038) | `block.topology` (default region) |

A silo's volume (`spec.volumes[].class`, `spec.disk.class`) on a class is a **Volume** object in
the silo's namespace, named `SILO-VOLUME-<8 hex of its ID>`, labelled `kevaso.com/silo` and
`kevaso.com/volume`. The control plane's volume controller is unchanged in what it decides (moves,
fencing, the K-033 fresh read, the K-037 records, kept volumes); what it used to ask a plugin it
now writes in the Volume's spec, and reads the answer in its status:

| was (plugin call) | spec the control plane writes | done when status says |
|---|---|---|
| EnsureVolume | the Volume exists: `class`, `id` (SILO-UID/VOLUME), `label`, `sizeBytes`, `region` | `handle` set, `observedGeneration` = generation (`phase: Ready`) |
| AttachVolume | `attachTo` (host name), `attachToID` (its provider ID) | `attachedTo` = that host, `device` set |
| DetachVolume | `attachTo: ""` | `attachedTo: ""` |
| DeleteVolume | the Volume is deleted (it keeps the finalizer `kevaso.com/volume`) | `phase: Deleted`; the control plane then removes the finalizer |

A provisioner writes **status only** (`volumes/status`); nobody but the control plane writes a
Volume's spec, creates or deletes one. A status answers the spec only when its
`observedGeneration` is the Volume's generation. `phase: Failed` with a message is an error the
control plane shows on the silo; anything else not yet done is waited on.

## Who may do what

- People and service accounts: read Volumes and StorageClasses per RBAC; create/update/delete
  StorageClasses per RBAC (cluster-scoped: in practice cluster admins). A Volume's create, spec
  update and delete are refused to everyone but kevasod and the admin socket.
- A worker: reads StorageClasses and Volumes (cluster-wide, like Silos); writes the status of a
  Volume whose class is a JuiceFS one, never a block class's; reads the value of a Secret in
  kevaso-system only when a JuiceFS class names it (write-only or not: the driver uses it as a
  silo uses a delivered secret).
- A provider controller: its service account in kevaso-system is bound to a ClusterRole with
  `volumes` get/list/watch and `volumes/status` update.

## The JuiceFS driver on a worker

On Linux with `/dev/fuse`, once a JuiceFS class exists, the worker fetches JuiceFS 1.4.2 (archive
and binary checked against pinned SHA-256s) to `/usr/local/lib/kevaso/juicefs/juicefs`, reads the
class's secret (`access-key`, `secret-key`, `meta-password`; to juicefs's environment only, never
its arguments), and checks the file system answers (`juicefs status`). Only then does it report the
class in `status.mountClasses`; the Host condition `StorageReady` names each class it doesn't
mount and why. The first Ready worker by name that reports a class provisions its volumes: the
file system is formatted the first time (never again), each volume is a folder `volumes/UID/NAME`
(mode 0711) held to its size by a directory quota (rounded up to GiB, grown online), and deleted
in the background. A volume's mount is `juicefs mount -d --subdir … --prefix-internal
--hide-internal` below `/var/lib/kevaso/volumes`, unmounted with umount(2).
