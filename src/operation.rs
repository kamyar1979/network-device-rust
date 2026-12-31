//! Typed imperative operations and their embedded DSL composition.

use crate::{
    AccessList, AccessListName, AddressFamily, BandwidthLimits, BandwidthPolicy, BgpNeighbor,
    BgpPassword, BgpVrf, DeviceError, InterfaceAddress, InterfaceAddressSet, InterfaceName,
    PolicyName, PolicyScope, PrefixList, PrefixListName, StaticRoute, StaticRouteKey,
    SwitchPortMode, Vlan, VlanId, Vrf, VrfMembership, VrfName, VrfOverlay,
};
use std::future::Future;
use std::net::IpAddr;

/// A device driver capable of executing one or more typed operations.
pub trait Driver: Send + Sync {
    /// Error type returned by this driver's operations, classified for callers.
    type Error: DeviceError;
}

/// Executes a specific operation on a [`Driver`].
///
/// Implement this trait for each operation a driver supports. External crates
/// can introduce their own operation types and implementations.
pub trait Execute<Operation: Send>: Driver {
    /// Value produced by this operation.
    type Output: Send;

    /// Executes the owned operation.
    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: Operation,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a;
}

/// A typed step in a direct-operation program.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationStep<Operation> {
    operation: Operation,
}

/// Starts a typed operation step.
pub const fn operation<Operation>(operation: Operation) -> OperationStep<Operation> {
    OperationStep { operation }
}

impl<Operation> OperationStep<Operation> {
    /// Sequences this step before `next`; the sequence returns the next step's output.
    pub fn then<Next>(self, next: Next) -> Sequence<Self, Next> {
        Sequence {
            first: self,
            second: next,
        }
    }
}

/// Two operation steps executed in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sequence<First, Second> {
    first: First,
    second: Second,
}

impl<First, Second> Sequence<First, Second> {
    /// Appends another step to this sequence.
    pub fn then<Next>(self, next: Next) -> Sequence<Self, Next> {
        Sequence {
            first: self,
            second: next,
        }
    }
}

/// Runs a DSL value against a statically selected driver.
pub trait Run<DriverType: Driver>: Send {
    /// Output of the final operation in this runnable value.
    type Output: Send;

    /// Runs the value, returning the first error or the final operation's output.
    #[allow(clippy::manual_async_fn)]
    fn run<'a>(
        self,
        driver: &'a DriverType,
    ) -> impl Future<Output = Result<Self::Output, DriverType::Error>> + Send + 'a
    where
        Self: 'a,
        DriverType: 'a;
}

impl<DriverType, Operation> Run<DriverType> for OperationStep<Operation>
where
    DriverType: Execute<Operation>,
    Operation: Send,
{
    type Output = <DriverType as Execute<Operation>>::Output;

    #[allow(clippy::manual_async_fn)]
    fn run<'a>(
        self,
        driver: &'a DriverType,
    ) -> impl Future<Output = Result<Self::Output, DriverType::Error>> + Send + 'a
    where
        Self: 'a,
        DriverType: 'a,
    {
        async move { driver.execute(self.operation).await }
    }
}

impl<DriverType, First, Second> Run<DriverType> for Sequence<First, Second>
where
    DriverType: Driver,
    First: Run<DriverType>,
    Second: Run<DriverType>,
{
    type Output = Second::Output;

    #[allow(clippy::manual_async_fn)]
    fn run<'a>(
        self,
        driver: &'a DriverType,
    ) -> impl Future<Output = Result<Self::Output, DriverType::Error>> + Send + 'a
    where
        Self: 'a,
        DriverType: 'a,
    {
        async move {
            self.first.run(driver).await?;
            self.second.run(driver).await
        }
    }
}

/// Desired administrative state for an interface.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AdministrativeState {
    /// The interface should be administratively enabled.
    Enabled,
    /// The interface should be administratively disabled.
    Disabled,
}

/// How an interface forwards: as a routed (layer-3) port or as a switch
/// (layer-2) port.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum InterfaceLayer {
    /// The interface routes: it can hold addresses and join a VRF.
    Routed,
    /// The interface switches frames in VLANs.
    Switched,
}

impl InterfaceLayer {
    /// Stable lower-case name: `routed` or `switched`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Routed => "routed",
            Self::Switched => "switched",
        }
    }
}

/// Converging operation: the interface forwards at this layer. Making a port
/// routed discards its switching settings. A driver refuses to make a port
/// switched while it holds addresses or belongs to a VRF, so no layer-3
/// configuration is lost as a side effect; the caller removes it first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetInterfaceLayer {
    /// Interface to change.
    pub interface: InterfaceName,
    /// Layer it must forward at.
    pub layer: InterfaceLayer,
}

impl SetInterfaceLayer {
    /// Creates the operation for one interface.
    pub const fn new(interface: InterfaceName, layer: InterfaceLayer) -> Self {
        Self { interface, layer }
    }
}

/// Read: the layer an interface forwards at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetInterfaceLayer {
    /// Interface to read.
    pub interface: InterfaceName,
}

impl GetInterfaceLayer {
    /// Creates the read for one interface.
    pub const fn new(interface: InterfaceName) -> Self {
        Self { interface }
    }
}

/// Converging operation: the VLAN exists with exactly this name (or none).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureVlan {
    /// Desired VLAN.
    pub vlan: Vlan,
}

impl EnsureVlan {
    /// Creates the operation for one VLAN.
    pub const fn new(vlan: Vlan) -> Self {
        Self { vlan }
    }
}

/// Converging operation: the VLAN is absent. Removing a missing VLAN
/// succeeds; a driver refuses the default VLAN and VLANs its platform
/// reserves. Ports still carrying the VLAN stop forwarding it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveVlan {
    /// VLAN to remove.
    pub id: VlanId,
}

impl RemoveVlan {
    /// Creates the operation for one VLAN.
    pub const fn new(id: VlanId) -> Self {
        Self { id }
    }
}

/// Read: a VLAN as the device holds it, or `None` when absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetVlan {
    /// VLAN to read.
    pub id: VlanId,
}

impl GetVlan {
    /// Creates the read for one VLAN.
    pub const fn new(id: VlanId) -> Self {
        Self { id }
    }
}

/// Converging operation: the switch port carries VLANs in this mode. The port
/// must be switched ([`InterfaceLayer::Switched`]) and an access VLAN must
/// exist; a driver refuses otherwise rather than changing the port's layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetSwitchPort {
    /// Switch port to change.
    pub interface: InterfaceName,
    /// How it carries VLANs.
    pub mode: SwitchPortMode,
}

impl SetSwitchPort {
    /// Creates the operation for one switch port.
    pub const fn new(interface: InterfaceName, mode: SwitchPortMode) -> Self {
        Self { interface, mode }
    }
}

/// Read: how a switch port carries VLANs. A driver refuses a routed port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetSwitchPort {
    /// Switch port to read.
    pub interface: InterfaceName,
}

impl GetSwitchPort {
    /// Creates the read for one switch port.
    pub const fn new(interface: InterfaceName) -> Self {
        Self { interface }
    }
}

/// Imperative operation to set an interface's administrative state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetInterfaceState {
    /// Interface to modify.
    pub interface: InterfaceName,
    /// Requested state.
    pub state: AdministrativeState,
}

impl SetInterfaceState {
    /// Creates the operation for one interface and state.
    pub fn new(interface: InterfaceName, state: AdministrativeState) -> Self {
        Self { interface, state }
    }
}

/// Imperative operation to set an interface description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetInterfaceDescription {
    /// Interface to modify.
    pub interface: InterfaceName,
    /// New description.
    pub description: String,
}

impl SetInterfaceDescription {
    /// Creates the operation for one interface and description.
    pub fn new(interface: InterfaceName, description: impl Into<String>) -> Self {
        Self {
            interface,
            description: description.into(),
        }
    }
}

/// Converging operation: the static route exists with this distance and tag.
/// A route in a VRF needs the VRF to exist on the device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureStaticRoute {
    /// Route to ensure.
    pub route: StaticRoute,
}

impl EnsureStaticRoute {
    /// Creates the operation for one static route.
    pub const fn new(route: StaticRoute) -> Self {
        Self { route }
    }
}

/// Converging operation: no static route with this identity remains.
/// Removing a missing route succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveStaticRoute {
    /// Identity of the route to remove.
    pub route: StaticRouteKey,
}

impl RemoveStaticRoute {
    /// Creates the operation for one static route.
    pub const fn new(route: StaticRouteKey) -> Self {
        Self { route }
    }
}

/// Converging operation: the VRF exists with exactly this route
/// distinguisher, these route targets and these address families.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureVrf {
    /// Desired VRF.
    pub vrf: Vrf,
}

impl EnsureVrf {
    /// Creates the operation for one VRF.
    pub const fn new(vrf: Vrf) -> Self {
        Self { vrf }
    }
}

/// Converging operation: the VRF and its static routes are absent. Removing a
/// missing VRF succeeds; a driver refuses while an interface is a member, so
/// no interface loses its addressing as a side effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveVrf {
    /// VRF to remove.
    pub name: VrfName,
}

impl RemoveVrf {
    /// Creates the operation for one VRF.
    pub const fn new(name: VrfName) -> Self {
        Self { name }
    }
}

/// Converging operation: the VRF is carried between devices with exactly this
/// VNI and these EVPN route targets, in every address family it routes. The
/// VRF must exist; one without a route distinguisher gets one the device
/// derives. How the device realizes the VNI is the driver's decision, local
/// resources it uses up included.
///
/// A driver rejects the operation when the device has no tunnel endpoint or
/// the VNI is in use elsewhere on it; it never creates the tunnel endpoint. A
/// device that cannot carry VRFs answers
/// [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureVrfOverlay {
    /// Desired overlay.
    pub overlay: VrfOverlay,
}

impl EnsureVrfOverlay {
    /// Creates the operation for one VRF.
    pub const fn new(overlay: VrfOverlay) -> Self {
        Self { overlay }
    }
}

/// Converging operation: the VRF has no VNI and no EVPN route targets, and is
/// local to the device. A VRF without an overlay, or a missing VRF, succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveVrfOverlay {
    /// VRF to make local.
    pub vrf: VrfName,
}

impl RemoveVrfOverlay {
    /// Creates the operation for one VRF.
    pub const fn new(vrf: VrfName) -> Self {
        Self { vrf }
    }
}

/// Reads the overlay of a VRF, or `None` when it has none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetVrfOverlay {
    /// VRF to read.
    pub vrf: VrfName,
}

impl GetVrfOverlay {
    /// Creates the operation for one VRF.
    pub const fn new(vrf: VrfName) -> Self {
        Self { vrf }
    }
}

/// Converging operation: the VRF has a BGP instance for exactly these address
/// families, announcing its connected and static routes. Neighbours the
/// instance has are left alone.
///
/// The VRF must exist, and so must its overlay when the instance uses it. A
/// driver rejects the operation when the device runs no BGP process or runs it
/// with another AS number; it never creates or renumbers the process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureBgpVrf {
    /// Desired BGP instance.
    pub instance: BgpVrf,
}

impl EnsureBgpVrf {
    /// Creates the operation for one VRF.
    pub const fn new(instance: BgpVrf) -> Self {
        Self { instance }
    }
}

/// Converging operation: the VRF has no BGP instance; removing a missing one
/// succeeds. A driver refuses while the instance has neighbours, so no session
/// is lost as a side effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveBgpVrf {
    /// VRF whose instance to remove.
    pub vrf: VrfName,
}

impl RemoveBgpVrf {
    /// Creates the operation for one VRF.
    pub const fn new(vrf: VrfName) -> Self {
        Self { vrf }
    }
}

/// Reads the BGP instance of a VRF, or `None` when it has none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetBgpVrf {
    /// VRF to read.
    pub vrf: VrfName,
}

impl GetBgpVrf {
    /// Creates the operation for one VRF.
    pub const fn new(vrf: VrfName) -> Self {
        Self { vrf }
    }
}

/// Converging operation: the prefix list exists with exactly these entries.
/// Neighbours using it filter by the new entries without losing their session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsurePrefixList {
    /// Desired list.
    pub list: PrefixList,
}

impl EnsurePrefixList {
    /// Creates the operation for one list.
    pub const fn new(list: PrefixList) -> Self {
        Self { list }
    }
}

/// Converging operation: the device has no prefix list of this name; removing
/// a missing one succeeds. A driver refuses while something uses the list, so
/// no neighbour is left without its filter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemovePrefixList {
    /// Name of the list to remove.
    pub name: PrefixListName,
    /// Address family of the list.
    pub family: AddressFamily,
}

impl RemovePrefixList {
    /// Creates the operation for one list.
    pub const fn new(name: PrefixListName, family: AddressFamily) -> Self {
        Self { name, family }
    }
}

/// Converging operation: the VRF has this BGP neighbour with exactly these
/// settings, and with this password or none.
///
/// The VRF's BGP instance must exist and carry the neighbour's address family,
/// and so must the prefix list it accepts; a driver rejects the operation
/// otherwise, and when the neighbour's AS number is the device's own.
///
/// A driver ensures that
/// - the session never runs without its filter and limit, not even at first;
/// - every route that passes the filter counts towards the limit;
/// - a neighbour that already matches keeps its session, also when the device
///   does not return the password for comparison;
/// - replacing the neighbour's AS number works without any other setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureBgpNeighbor {
    /// Desired neighbour.
    pub neighbor: BgpNeighbor,
    /// Password of the session; `None` for a session without one.
    pub password: Option<BgpPassword>,
}

impl EnsureBgpNeighbor {
    /// Creates the operation for a neighbour without a password.
    pub const fn new(neighbor: BgpNeighbor) -> Self {
        Self {
            neighbor,
            password: None,
        }
    }

    /// Sets the session's password.
    pub fn password(mut self, password: BgpPassword) -> Self {
        self.password = Some(password);
        self
    }
}

/// Converging operation: the VRF has no BGP neighbour at this address;
/// removing a missing one succeeds. Its prefix list stays.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveBgpNeighbor {
    /// VRF of the neighbour.
    pub vrf: VrfName,
    /// Address of the neighbour.
    pub peer: IpAddr,
}

impl RemoveBgpNeighbor {
    /// Creates the operation for one neighbour.
    pub const fn new(vrf: VrfName, peer: IpAddr) -> Self {
        Self { vrf, peer }
    }
}

/// Reads a BGP neighbour's settings and session, or `None` when the VRF has
/// no such neighbour. The password is never returned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetBgpNeighbor {
    /// VRF of the neighbour.
    pub vrf: VrfName,
    /// Address of the neighbour.
    pub peer: IpAddr,
}

impl GetBgpNeighbor {
    /// Creates the operation for one neighbour.
    pub const fn new(vrf: VrfName, peer: IpAddr) -> Self {
        Self { vrf, peer }
    }
}

/// Converging operation: the interface forwards in this routing table. A
/// named VRF must already exist. On most platforms moving an interface to
/// another table removes its layer-3 addresses; the caller re-applies them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetInterfaceVrf {
    /// Interface to place.
    pub interface: InterfaceName,
    /// Table it forwards in.
    pub membership: VrfMembership,
}

impl SetInterfaceVrf {
    /// Creates the operation for one interface.
    pub const fn new(interface: InterfaceName, membership: VrfMembership) -> Self {
        Self {
            interface,
            membership,
        }
    }
}

/// Converging operation: the address is configured on the interface in its
/// current routing table. An interface has one primary IPv4 address, so a
/// primary replaces the current one; an address already present with another
/// role takes the requested role. The interface must route
/// ([`InterfaceLayer::Routed`]); a driver refuses a switch port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureInterfaceAddress {
    /// Interface to address.
    pub interface: InterfaceName,
    /// Address it must hold.
    pub address: InterfaceAddress,
}

impl EnsureInterfaceAddress {
    /// Creates the operation for one interface address.
    pub const fn new(interface: InterfaceName, address: InterfaceAddress) -> Self {
        Self { interface, address }
    }
}

/// Converging operation: the interface no longer holds this IP address, with
/// any prefix length; removing a missing address succeeds. A driver refuses
/// to remove the primary IPv4 address while secondary ones remain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveInterfaceAddress {
    /// Interface to change.
    pub interface: InterfaceName,
    /// Address to remove.
    pub address: IpAddr,
}

impl RemoveInterfaceAddress {
    /// Creates the operation for one interface address.
    pub const fn new(interface: InterfaceName, address: IpAddr) -> Self {
        Self { interface, address }
    }
}

/// Converging operation: the interface holds exactly these addresses in its
/// current routing table, in every address family; addresses it holds beyond
/// them are removed. An empty set removes every address. A non-empty set
/// needs a routed interface; a driver refuses a switch port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetInterfaceAddresses {
    /// Interface to address.
    pub interface: InterfaceName,
    /// Its complete set of addresses.
    pub addresses: InterfaceAddressSet,
}

impl SetInterfaceAddresses {
    /// Creates the operation for one interface.
    pub const fn new(interface: InterfaceName, addresses: InterfaceAddressSet) -> Self {
        Self {
            interface,
            addresses,
        }
    }
}

/// Read: the layer-3 addresses of an interface, sorted, in its current
/// routing table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetInterfaceAddresses {
    /// Interface to read.
    pub interface: InterfaceName,
}

impl GetInterfaceAddresses {
    /// Creates the read for one interface.
    pub const fn new(interface: InterfaceName) -> Self {
        Self { interface }
    }
}

/// Read: a VRF as the device holds it, or `None` when absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetVrf {
    /// VRF to read.
    pub name: VrfName,
}

impl GetVrf {
    /// Creates the read for one VRF.
    pub const fn new(name: VrfName) -> Self {
        Self { name }
    }
}

/// Converging operation: the policy exists on the device with exactly these
/// limits, created or updated as needed; running it again changes nothing. Only devices that support
/// policies implement it; the caller decides from the device's capabilities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureBandwidthPolicy {
    /// Policy to define.
    pub policy: BandwidthPolicy,
}

impl EnsureBandwidthPolicy {
    /// Creates the operation for one policy.
    pub const fn new(policy: BandwidthPolicy) -> Self {
        Self { policy }
    }
}

/// Converging operation: the policy is not defined on the device. Removing a
/// missing policy succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveBandwidthPolicy {
    /// Policy to remove.
    pub name: PolicyName,
}

impl RemoveBandwidthPolicy {
    /// Creates the operation for one policy.
    pub const fn new(name: PolicyName) -> Self {
        Self { name }
    }
}

/// Converging operation: the predefined policy applies to the interface's
/// traffic in the given scope. The policy, and for an access-list scope the
/// access list, must already exist; a driver adds only what the scope needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachBandwidthPolicy {
    /// Predefined policy to attach.
    pub name: PolicyName,
    /// Interface the policy applies to.
    pub interface: InterfaceName,
    /// Traffic it applies to.
    pub scope: PolicyScope,
}

impl AttachBandwidthPolicy {
    /// Creates the operation for one policy, interface and scope.
    pub const fn new(name: PolicyName, interface: InterfaceName, scope: PolicyScope) -> Self {
        Self {
            name,
            interface,
            scope,
        }
    }
}

/// Converging operation: the policy no longer applies to the interface's
/// traffic in the given scope. The policy itself stays defined.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetachBandwidthPolicy {
    /// Policy to detach.
    pub name: PolicyName,
    /// Interface to detach it from.
    pub interface: InterfaceName,
    /// Traffic it no longer applies to.
    pub scope: PolicyScope,
}

impl DetachBandwidthPolicy {
    /// Creates the operation for one policy, interface and scope.
    pub const fn new(name: PolicyName, interface: InterfaceName, scope: PolicyScope) -> Self {
        Self {
            name,
            interface,
            scope,
        }
    }
}

/// Converging operation: the interface's traffic is rate-limited directly with
/// these limits. This is the enforcement for devices without policy support.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetInterfaceBandwidthLimit {
    /// Interface to limit.
    pub interface: InterfaceName,
    /// Limits to enforce.
    pub limits: BandwidthLimits,
}

impl SetInterfaceBandwidthLimit {
    /// Creates the operation for one interface.
    pub const fn new(interface: InterfaceName, limits: BandwidthLimits) -> Self {
        Self { interface, limits }
    }
}

/// Converging operation: no direct rate limit remains on the interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveInterfaceBandwidthLimit {
    /// Interface to release.
    pub interface: InterfaceName,
}

impl RemoveInterfaceBandwidthLimit {
    /// Creates the operation for one interface.
    pub const fn new(interface: InterfaceName) -> Self {
        Self { interface }
    }
}

/// Converging operation: the access list exists with exactly these entries,
/// in this order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsureAccessList {
    /// Desired list.
    pub list: AccessList,
}

impl EnsureAccessList {
    /// Creates the operation for one list.
    pub const fn new(list: AccessList) -> Self {
        Self { list }
    }
}

/// Converging operation: the access list is absent. Removing a missing list
/// succeeds; a driver refuses while a policy is attached to its traffic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveAccessList {
    /// List to remove.
    pub name: AccessListName,
}

impl RemoveAccessList {
    /// Creates the operation for one list.
    pub const fn new(name: AccessListName) -> Self {
        Self { name }
    }
}

/// Read: an access list as the device holds it, or `None` when absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAccessList {
    /// List to read.
    pub name: AccessListName,
}

impl GetAccessList {
    /// Creates the read for one list.
    pub const fn new(name: AccessListName) -> Self {
        Self { name }
    }
}

/// Read: the interface's administrative state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetInterfaceState {
    /// Interface to read.
    pub interface: InterfaceName,
}

impl GetInterfaceState {
    /// Creates the read for one interface.
    pub const fn new(interface: InterfaceName) -> Self {
        Self { interface }
    }
}

/// Read: a bandwidth policy as the device holds it, or `None` when absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetBandwidthPolicy {
    /// Policy to read.
    pub name: PolicyName,
}

impl GetBandwidthPolicy {
    /// Creates the read for one policy.
    pub const fn new(name: PolicyName) -> Self {
        Self { name }
    }
}

/// Read: the policies attached to an interface and its direct rate limit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetInterfacePolicies {
    /// Interface to read.
    pub interface: InterfaceName,
}

impl GetInterfacePolicies {
    /// Creates the read for one interface.
    pub const fn new(interface: InterfaceName) -> Self {
        Self { interface }
    }
}
