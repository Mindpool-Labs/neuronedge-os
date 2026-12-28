# Developer Edge Kit

Use this Apache-2.0 kit only for simulation. The simulator models ROS 2 and Eclipse Zenoh transport semantics over authenticated Unix sockets. It has no physical actuator driver, DDS discovery, or public network route. Do not connect it to a robot.

## Check the board

The target is a Raspberry Pi 5 with Ubuntu Server 26.04 LTS, aarch64, and a linux-raspi kernel at version 7.0 or later. Run these checks on the board. Stop if a check fails.

```sh
set -eu
tr -d '\000' </proc/device-tree/model | grep 'Raspberry Pi 5'
. /etc/os-release
test "$ID" = ubuntu
test "$VERSION_ID" = 26.04
test "$(uname -m)" = aarch64
release=$(uname -r)
case "$release" in *-raspi) ;; *) exit 1 ;; esac
dpkg --compare-versions "${release%%-*}" ge 7.0
dpkg-query -W "linux-image-$release"
grep -x 'CONFIG_SECURITY_LANDLOCK=y' "/boot/config-$release"
tr ',' '\n' </sys/kernel/security/lsm | grep -x landlock
```

Check the running kernel as well as the installed package. The daemon requires full Landlock ABI v5 enforcement and a seccomp-BPF filter. Check the daemon status for both flags. The native ARM64 CI job checks the AArch64 audit architecture and starts the confined daemon. A CI runner cannot verify a board's boot configuration.

## Separate the two tasks

| Task | Lease | On loss of motion authority |
| --- | ---: | --- |
| `edge-observe` | 900 s | Continue to record permitted sensor readings under its own lease. |
| `edge-motion-envelope` | 60 s | Stop, verify zero speed, and settle the emitted setpoints. |

```text
host governor  -->  keyless relay  -->  private router  -->  simulator
     |                                                          |
     +------------ direct challenge, open and stop --------------+
     <------------ signed pose, status and stop proof -----------+
```

The host signs each command. The router assigns a publisher identity to the connection. The receiver checks that identity, the topic, the host signature, the session, the sequence, the time limits and the speed limits. Its watchdog starts braking at the earlier of the hold limit and the stop trigger. A delivery confirmation does not prove that motion stopped. Wait for signed stationary evidence. If the evidence is missing, keep the actuator locked until verified reconciliation.

## Configure an external supervisor

The units in `systemd/` are templates for an installation supervisor. The daemon does not launch the relay. Motion control is a Rust API. There is no motion CLI or motion IPC command. The installer must supply the supervisor, trusted configuration, enrolled hardware keys, signed pack manifest and simulator integration. The example restricts both services to Unix sockets. Coordinator tests use a mock transport.

1. Create separate non-login accounts and primary groups named `neuronedge` and `neuronedge-relay`. Install both binaries as root in a root-owned directory. Set owner and group to root and mode to 0555. Mount the binary directory read-only. Install a root-owned SHA-256 checksum file for the relay at the location in the unit. Generate its single entry from the signed manifest and use the absolute installed binary name. The unit verifies the digest before each launch. Neither service account may replace a binary or change its parent directory.
2. Set the daemon's expected UID and GID to the numeric values from `id neuronedge`. Limit its writable paths to its private runtime and state directories. Keep the checkpoint outside the database directory. Give only the authority access to the signing credentials. Keep the simulator's key separate. Install the unit files and run `systemd-analyze verify` on both files before loading them.
3. Pin the domain, actuator, receiver key, host key, control endpoint and authorized publisher. Set `pinned_sim_actuators` in the trusted daemon configuration. In the Rust embedding, supply `workflows`, `workflow_profiles` and `edge_workspace` before startup. The daemon registers the motion and observation adapters and binds its capability host to the runtime. Require the signed side-effecting pack and a fresh local FIDO2 assertion. Use `CapabilityHost::open_motion_envelope` for admission. Do not give the relay a runtime handle, a key or a control socket.
4. For each approved activation, create a fresh supervisor-owned directory named `neuronedge-activation` under the system runtime directory. Give the relay group search access only (0710). Bind `commands.sock` and `router.sock` there with mode 0600 and the relay account as owner. Refuse existing entries. Start the relay unit, check both peer UIDs against the relay account, accept one connection per socket and unlink both names. Pass the router connection, expected relay UID and optional PID to `serve_publisher` and the command connection to `RouterPeerHandle::receive`. Use `publish_async` on an async host.
5. Give the receiver a private listener at the pinned control path. Restrict access to the host. Run `DirectControlServer::serve` on a blocking worker and `DirectControlClient::connect` in the host. For a single process, use `SimMotionReceiver::direct_control`. Keep the receiver's Tokio runtime and monotonic clock active. Its watchdog runs automatically. On disable, revoke admission, request the stop, and collect the signed acknowledgement even if the relay has exited. Remove the activation directory. Require a new approval before restart.

## Run the checks

Build the `task-runtime-verify` binary in a matching sibling Task Runtime checkout. Run the transport tests and the `edge_dev_kit_gates` conformance target. Set `TASK_RUNTIME_FIXTURES` and `TASK_RUNTIME_VERIFY` if the fixtures or verifier are elsewhere. The tests use synthetic credentials with the production FIDO2 assertion verifier.

## Limits

Linux process confinement shares the host kernel. It provides no VM isolation or hardware attestation. The simulated braking model has no safety-PLC rating. Timing checks use a controlled clock and give no real-time hardware guarantee. The FIPS-capable build makes no CMVP validation claim.
