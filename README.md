# network-device

`network-device` is a dependency-free Rust core for configuring network
devices of any vendor with one uniform eDSL. A program of vendor-neutral
operations can be:

- **applied to a device** by a vendor driver (for example `nxapi` for Cisco
  NX-API), or
- **recorded as desired state** by `DesiredStateRecorder` and rendered as a
  neutral infrastructure-as-code (IaC) document.

Operations state **what** must hold on a device; each driver decides **how**
its device realizes it. Mutating operations converge (running one again when
the device already matches changes nothing), which is what makes the same
program both executable and declarative. Reads return normalized values for
discovery and for comparing a device with its desired state.

The crate contains neutral domain values, the standard operations, and open
extension contracts. It contains no protocol clients, vendor payloads,
persistence, IaC tool dependencies, or async runtime.

## Neutral operations

| Operation | Effect | Output |
| --- | --- | --- |
| `SetInterfaceState`, `SetInterfaceDescription` | Interface administrative state, description | `Change` |
| `EnsureVrf`, `RemoveVrf` | The VRF exists with exactly this route distinguisher, route targets and address families / is absent (refused while an interface is a member) | `Change` |
| `EnsureVrfOverlay`, `RemoveVrfOverlay` | The VRF is carried between devices with exactly this VNI and these EVPN route targets (refused without a tunnel endpoint) / is local to the device | `Change` |
| `EnsureBgpVrf`, `RemoveBgpVrf` | The VRF has a BGP instance announcing its connected and static routes, over its overlay too when asked (refused when the device runs no BGP, or another AS number) / has none (refused while it has neighbours) | `Change` |
| `EnsurePrefixList`, `RemovePrefixList` | The prefix list exists with exactly these entries / is absent (refused while in use) | `Change` |
| `EnsureBgpNeighbor`, `RemoveBgpNeighbor` | The VRF has this BGP neighbour with exactly these settings and this password or none, never unfiltered or unlimited, and keeping its session when nothing changed (refused without the VRF's BGP instance or the prefix list) / has no neighbour at this address | `Change` |
| `SetInterfaceAddresses` | The interface holds exactly this `InterfaceAddressSet` in its current routing table; other addresses are removed, an empty set removes all | `Change` |
| `SetInterfaceLayer` | The interface is a routed (layer-3) port or a switch (layer-2) port; making it switched is refused while it holds addresses or belongs to a VRF | `Change` |
| `EnsureVlan`, `RemoveVlan` | The VLAN exists with exactly this name / is absent (refused for the default VLAN) | `Change` |
| `SetSwitchPort` | The switch port is an access port in one VLAN, or a trunk with a native VLAN and an allowed set (refused on a routed port) | `Change` |
| `SetInterfaceVrf` | The interface forwards in the global table or a named VRF | `Change` |
| `EnsureInterfaceAddress`, `RemoveInterfaceAddress` | The interface holds this address in its current routing table (a primary IPv4 address replaces the current primary) / no longer holds this IP address (refused for a primary while secondaries remain) | `Change` |
| `EnsureStaticRoute`, `RemoveStaticRoute` | The route (global table or a VRF; address or discard next hop) exists with this distance and tag / no route with this identity remains | `Change` |
| `EnsureBandwidthPolicy`, `RemoveBandwidthPolicy` | The policy exists on the device with exactly these limits / is absent | `Change` |
| `AttachBandwidthPolicy`, `DetachBandwidthPolicy` | The predefined policy applies / no longer applies to an interface, scoped to all its traffic or to the traffic matching a named access list | `Change` |
| `EnsureAccessList`, `RemoveAccessList` | The named access list exists with exactly these entries / is absent | `Change` |
| `SetInterfaceBandwidthLimit`, `RemoveInterfaceBandwidthLimit` | The interface is rate-limited directly / no longer limited, for devices without policy support | `Change` |
| `GetInterfaceState` | Read | `AdministrativeState` |
| `GetBandwidthPolicy` | Read | `Option<BandwidthPolicy>` |
| `GetInterfacePolicies` | Read: attached policies with their scopes, and the direct rate limit | `InterfacePolicies` |
| `GetAccessList` | Read | `Option<AccessList>` |
| `GetVrf` | Read | `Option<Vrf>` |
| `GetVrfOverlay` | Read | `Option<VrfOverlay>` |
| `GetBgpVrf` | Read | `Option<BgpVrf>` |
| `GetBgpNeighbor` | Read: settings, session state and accepted routes, never the password | `Option<BgpNeighborState>` |
| `GetInterfaceLayer` | Read: routed or switched | `InterfaceLayer` |
| `GetVlan` | Read | `Option<Vlan>` |
| `GetSwitchPort` | Read: access or trunk settings | `SwitchPortMode` |
| `GetInterfaceAddresses` | Read: the interface's addresses in its current routing table | `Vec<InterfaceAddress>` |

A `BandwidthPolicy` is a validated `PolicyName` with `BandwidthLimits`: an
ingress and/or egress `BandwidthLimit` (rate in bits per second, optional
burst in bytes). `Change` is `Unchanged` or `Changed { writes }`.

An `InterfaceAddress` is an interface's own unicast address with the prefix
length of its connected network (`192.0.2.1/24`); an IPv4 address is primary
or secondary (`198.51.100.1/24 secondary`), an IPv6 address has no role. On
most platforms moving an interface to another routing table removes its
addresses, so a program sets the VRF first and the addresses after it.

A `VrfOverlay` says that a VRF spans devices, not how a device builds that: a
driver picks the method its device supports and manages any local number it
uses up. The tunnel endpoint and the BGP process must already exist; no
operation creates them. A program sets the VRF, then its overlay, then its BGP
instance, and removes them in the reverse order.

An `AccessList` is a caller-named list of permit entries, each matching IP
traffic by source and/or destination prefix.

Policies are defined once on a device and then only attached. Attaching never
creates a policy of its own; a driver adds at most what the scope needs (for
an access-list scope, for example, a classifier referencing the list). Which
enforcement a device gets (attaching a predefined policy, or a direct rate
limit on a device without policy support), which scope, and how access lists
are named are the caller's decisions, made from what it knows about the
device; a driver implements the operations its devices support
and answers the others with `ErrorKind::Unsupported`.

Every driver error implements `DeviceError` and is classified by `ErrorKind`:
`Unsupported`, `Rejected`, `Transient` (safe to retry), `UnknownOutcome` (a
write may have been applied), or `Authentication`, together with the number of
device writes acknowledged before the failure. Callers decide retries and
outcomes from the kind, never from vendor error types.

## Run-time dispatch

A driver implementing `Execute` for the whole neutral set (`NeutralDriver`) is
automatically a `DynDriver`, an object-safe trait. A caller that chooses the
driver at run time, for example per device from its own records, holds a
`Box<dyn DynDriver>` and runs a list of `DeviceOperation`s:

```rust,ignore
match network_device::run(driver.as_ref(), operations).await {
    Ok(outputs) => { /* every operation applied */ }
    Err(error) => {
        // error.completed_operations, error.completed_writes, error.kind()
    }
}
```

`run` executes in order, stops at the first error, and reports how far the
program got. A driver lacking a capability still implements the operation and
fails it with `ErrorKind::Unsupported` (see `Unsupported`).

## Desired state and neutral IaC

`DesiredStateRecorder` is a driver for the whole neutral set that changes no
device: it records what each operation requires into a `DesiredState` for one
device. Converging writes become entries that are present or explicitly
absent, so the state says both what must exist and what must be removed.
Reads answer from the recorded state.

```rust,ignore
let recorder = DesiredStateRecorder::new("leaf-1");
network_device::run(&recorder, operations).await?;
std::fs::write("leaf-1.json", recorder.into_state().to_json())?;
```

`DesiredState::to_json` renders a neutral document with the schema
`network-device.desired-state/8`: pretty-printed JSON with fixed key order
and sorted entries, so the same state always renders the same bytes and
changes diff cleanly. Tool-specific IaC (Terraform, Ansible, vendor
templates) is generated from this document or from `DesiredState` by an
`IacBackend`; this crate depends on none of those tools.

## Operational eDSL

Implement `Driver` and `Execute<Operation>` for each supported operation. The
operation types are owned by the caller and consumed exactly once. The eDSL
composes these operations with statically typed `then`; it executes in order,
stops at the first error, and returns the last operation's output.

```rust
use network_device::{
    AdministrativeState, Driver, Execute, InterfaceName, Run, SetInterfaceState,
    operation,
};
use std::convert::Infallible;
use std::future::Future;

struct Device;

impl Driver for Device {
    type Error = Infallible;
}

impl Execute<SetInterfaceState> for Device {
    type Output = ();

    fn execute<'a>(
        &'a self,
        operation: SetInterfaceState,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let _interface = operation.interface;
            let _state = operation.state;
            Ok(())
        }
    }
}

async fn enable() -> Result<(), Infallible> {
    let interface = InterfaceName::try_from("Ethernet1/1").expect("valid interface name");
    operation(SetInterfaceState::new(interface, AdministrativeState::Enabled))
        .run(&Device)
        .await
}
```

### Connecting and authenticating a driver

Implement `DriverConnector` in the protocol/provider integration crate. The
connector defines its own target, authentication, driver, and connection error
types, and consumes the authentication value while constructing an
authenticated driver. It does not retrieve credentials.

An integration resolves credentials from its own credential store, converts
them to the selected connector's `Authentication` type, and then calls
`connect`:

```rust,ignore
let credential = credential_provider.credential(query).await?;
let authentication = ProviderAuthentication::try_from(credential.material)?;
let driver = connector.connect(&target, authentication).await?;

operation(provider_operation).run(&driver).await?;
```

This keeps secret retrieval, leases, and renewal in the external credential
integration while keeping protocol-specific authentication in the provider.
`network-device` itself has no dependency on Vault or any other credential
backend. The associated types and returned driver use static
dispatch; the connector contract adds no `Box`, trait object, or shared-state
wrapper.

Sequential composition is static and has no boxing or dynamic dispatch:

```rust,ignore
operation(SetInterfaceDescription::new(interface.clone(), "uplink"))
    .then(operation(SetInterfaceState::new(interface, AdministrativeState::Enabled)))
    .run(&driver)
    .await?;
```

Each downstream crate can define its own operation and implement
`Execute<CustomOperation>` for a driver it owns, or implement a standard
operation for its own driver. New operation kinds do not require changes to
this crate.

## IaC backends

`IacBackend<Resource>` plans and applies a desired resource with a
backend-specific plan and result, for example a `DesiredState` rendered into a
tool's files. The finer-grained resources `InterfaceConfiguration` and
`StaticRouteConfiguration` remain available.

Desired-state resources are not imperative commands. For example,
`InterfaceConfiguration` describes a target configuration, while
`SetInterfaceState` asks a driver to perform an operation now. Both can use
the same neutral values such as `InterfaceName` and `AdministrativeState`.

`IacBackend<Resource>` is generic over the resource type, not a closed enum.
Each backend chooses its own plan and apply result types and implements only
the resource types it supports:

```rust
use network_device::{
    AdministrativeState, IacBackend, InterfaceConfiguration, InterfaceName,
};
use std::convert::Infallible;
use std::future::Future;

struct ExampleBackend;

impl IacBackend<InterfaceConfiguration> for ExampleBackend {
    type Error = Infallible;
    type Plan = String;
    type ApplyResult = ();

    fn plan<'a>(
        &'a self,
        desired: &'a InterfaceConfiguration,
    ) -> impl Future<Output = Result<Self::Plan, Self::Error>> + Send + 'a {
        async move { Ok(format!("configure {}", desired.name)) }
    }

    fn apply<'a>(
        &'a self,
        _desired: &'a InterfaceConfiguration,
    ) -> impl Future<Output = Result<Self::ApplyResult, Self::Error>> + Send + 'a {
        async { Ok(()) }
    }
}

async fn apply() -> Result<(), Infallible> {
    let desired = InterfaceConfiguration::new(
        InterfaceName::try_from("Ethernet1/1").expect("valid interface name"),
    )
    .administrative_state(AdministrativeState::Enabled)
    .description("uplink");
    let backend = ExampleBackend;
    let _plan = backend.plan(&desired).await?;
    backend.apply(&desired).await
}
```

Potential implementation crates include `network-device-nxapi`,
`network-device-netconf`, `network-device-terraform`,
`network-device-opentofu`, and `network-device-pulumi`. Those names describe
future integrations only; this crate implements none of them. Terraform and
Pulumi have different semantics, so the shared IaC contract deliberately
stops at generic `plan` and `apply` operations with backend-specific result
types.

## Base Types

- `InterfaceName` rejects empty names and control characters but preserves
  vendor-specific spelling.
- `IpPrefix` validates IPv4 and IPv6 prefix lengths.
- `VrfName` accepts 1 to 32 ASCII letters, digits, `-`, `_` or `.`, starting
  with a letter or digit; `Vrf` routes at least one `AddressFamily`, and its
  route distinguisher and route targets are RFC 4364 `ExtendedCommunity`
  values (`65000:100`, `192.0.2.1:7`, `4200000000:7`).
- `Vni` is 1 to 16777215 and `Asn` 1 to 4294967295; `BgpVrf` carries at least
  one address family.
- `PrefixList` holds networks of one address family, each with the longest
  prefix length it matches. `BgpNeighbor` always names one as its filter and has
  a `PrefixLimit`. `BgpPassword` is only written: no
  `Debug` form, error, read or recorded state contains it.
- `StaticRoute` is a `StaticRouteKey` (VRF or global table, destination, and
  an address or discard `NextHop` of the destination's family) with an
  administrative distance and an optional tag. `RemoveStaticRoute` takes the
  key, so several next hops for one destination stay separate routes.
- `PolicyName` accepts 1 to 63 ASCII letters, digits, hyphens or underscores;
  `BandwidthPolicy` limits at least one direction.
- Standard operations: see the table above.
- Standard desired resources: `DesiredState`, `InterfaceConfiguration`, and
  `StaticRouteConfiguration`.

These are shared semantic types, not a claim that every device protocol maps
them to identical native paths or payloads.
