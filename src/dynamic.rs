//! Run-time dispatch over the neutral operation set.
//!
//! The typed eDSL fixes the driver at compile time. A caller that chooses the
//! driver at run time (for example per device, from its own records) holds a
//! `Box<dyn DynDriver>` instead and runs a [`DeviceOperation`] list with
//! [`run`]. Every driver that implements [`Execute`] for the whole neutral set
//! is a [`DynDriver`] through a blanket implementation.

use crate::{
    AccessList, AdministrativeState, AttachBandwidthPolicy, BandwidthPolicy, Change,
    DetachBandwidthPolicy, DeviceError, Driver, EnsureAccessList, EnsureBandwidthPolicy,
    EnsureStaticRoute, ErrorKind, Execute, GetAccessList, GetBandwidthPolicy, GetInterfacePolicies,
    GetInterfaceState, InterfacePolicies, RemoveAccessList, RemoveBandwidthPolicy,
    RemoveInterfaceBandwidthLimit, RemoveStaticRoute, SetInterfaceBandwidthLimit,
    SetInterfaceDescription, SetInterfaceState,
};
use crate::{
    BgpNeighborState, EnsureBgpNeighbor, EnsurePrefixList, GetBgpNeighbor, RemoveBgpNeighbor,
    RemovePrefixList,
};
use crate::{
    BgpVrf, EnsureBgpVrf, EnsureInterfaceAddress, EnsureVrf, EnsureVrfOverlay, GetBgpVrf,
    GetInterfaceAddresses, GetInterfaceLayer, GetVrf, GetVrfOverlay, InterfaceAddress,
    InterfaceLayer, RemoveBgpVrf, RemoveInterfaceAddress, RemoveVrf, RemoveVrfOverlay,
    SetInterfaceLayer, SetInterfaceVrf, Vrf, VrfOverlay,
};
use crate::{
    EnsureVlan, GetSwitchPort, GetVlan, RemoveVlan, SetInterfaceAddresses, SetSwitchPort,
    SwitchPortMode, Vlan,
};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// One operation of the neutral set, chosen at run time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceOperation {
    /// See [`SetInterfaceState`].
    SetInterfaceState(SetInterfaceState),
    /// See [`SetInterfaceDescription`].
    SetInterfaceDescription(SetInterfaceDescription),
    /// See [`EnsureStaticRoute`].
    EnsureStaticRoute(EnsureStaticRoute),
    /// See [`RemoveStaticRoute`].
    RemoveStaticRoute(RemoveStaticRoute),
    /// See [`EnsureBandwidthPolicy`].
    EnsureBandwidthPolicy(EnsureBandwidthPolicy),
    /// See [`RemoveBandwidthPolicy`].
    RemoveBandwidthPolicy(RemoveBandwidthPolicy),
    /// See [`AttachBandwidthPolicy`].
    AttachBandwidthPolicy(AttachBandwidthPolicy),
    /// See [`DetachBandwidthPolicy`].
    DetachBandwidthPolicy(DetachBandwidthPolicy),
    /// See [`SetInterfaceBandwidthLimit`].
    SetInterfaceBandwidthLimit(SetInterfaceBandwidthLimit),
    /// See [`RemoveInterfaceBandwidthLimit`].
    RemoveInterfaceBandwidthLimit(RemoveInterfaceBandwidthLimit),
    /// See [`EnsureAccessList`].
    EnsureAccessList(EnsureAccessList),
    /// See [`RemoveAccessList`].
    RemoveAccessList(RemoveAccessList),
    /// See [`GetInterfaceState`].
    GetInterfaceState(GetInterfaceState),
    /// See [`GetBandwidthPolicy`].
    GetBandwidthPolicy(GetBandwidthPolicy),
    /// See [`GetInterfacePolicies`].
    GetInterfacePolicies(GetInterfacePolicies),
    /// See [`GetAccessList`].
    GetAccessList(GetAccessList),
    /// See [`EnsureVrf`].
    EnsureVrf(EnsureVrf),
    /// See [`RemoveVrf`].
    RemoveVrf(RemoveVrf),
    /// See [`SetInterfaceVrf`].
    SetInterfaceVrf(SetInterfaceVrf),
    /// See [`GetVrf`].
    GetVrf(GetVrf),
    /// See [`EnsureVrfOverlay`].
    EnsureVrfOverlay(EnsureVrfOverlay),
    /// See [`RemoveVrfOverlay`].
    RemoveVrfOverlay(RemoveVrfOverlay),
    /// See [`GetVrfOverlay`].
    GetVrfOverlay(GetVrfOverlay),
    /// See [`EnsureBgpVrf`].
    EnsureBgpVrf(EnsureBgpVrf),
    /// See [`RemoveBgpVrf`].
    RemoveBgpVrf(RemoveBgpVrf),
    /// See [`GetBgpVrf`].
    GetBgpVrf(GetBgpVrf),
    /// See [`EnsurePrefixList`].
    EnsurePrefixList(EnsurePrefixList),
    /// See [`RemovePrefixList`].
    RemovePrefixList(RemovePrefixList),
    /// See [`EnsureBgpNeighbor`].
    EnsureBgpNeighbor(EnsureBgpNeighbor),
    /// See [`RemoveBgpNeighbor`].
    RemoveBgpNeighbor(RemoveBgpNeighbor),
    /// See [`GetBgpNeighbor`].
    GetBgpNeighbor(GetBgpNeighbor),
    /// See [`EnsureInterfaceAddress`].
    EnsureInterfaceAddress(EnsureInterfaceAddress),
    /// See [`RemoveInterfaceAddress`].
    RemoveInterfaceAddress(RemoveInterfaceAddress),
    /// See [`GetInterfaceAddresses`].
    GetInterfaceAddresses(GetInterfaceAddresses),
    /// See [`SetInterfaceLayer`].
    SetInterfaceLayer(SetInterfaceLayer),
    /// See [`GetInterfaceLayer`].
    GetInterfaceLayer(GetInterfaceLayer),
    /// See [`EnsureVlan`].
    EnsureVlan(EnsureVlan),
    /// See [`RemoveVlan`].
    RemoveVlan(RemoveVlan),
    /// See [`GetVlan`].
    GetVlan(GetVlan),
    /// See [`SetSwitchPort`].
    SetSwitchPort(SetSwitchPort),
    /// See [`GetSwitchPort`].
    GetSwitchPort(GetSwitchPort),
    /// See [`SetInterfaceAddresses`].
    SetInterfaceAddresses(SetInterfaceAddresses),
}

impl DeviceOperation {
    /// Stable snake-case name of the operation, for diagnostics.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SetInterfaceState(_) => "set_interface_state",
            Self::SetInterfaceDescription(_) => "set_interface_description",
            Self::EnsureStaticRoute(_) => "ensure_static_route",
            Self::RemoveStaticRoute(_) => "remove_static_route",
            Self::EnsureBandwidthPolicy(_) => "ensure_bandwidth_policy",
            Self::RemoveBandwidthPolicy(_) => "remove_bandwidth_policy",
            Self::AttachBandwidthPolicy(_) => "attach_bandwidth_policy",
            Self::DetachBandwidthPolicy(_) => "detach_bandwidth_policy",
            Self::SetInterfaceBandwidthLimit(_) => "set_interface_bandwidth_limit",
            Self::RemoveInterfaceBandwidthLimit(_) => "remove_interface_bandwidth_limit",
            Self::EnsureAccessList(_) => "ensure_access_list",
            Self::RemoveAccessList(_) => "remove_access_list",
            Self::GetInterfaceState(_) => "get_interface_state",
            Self::GetBandwidthPolicy(_) => "get_bandwidth_policy",
            Self::GetInterfacePolicies(_) => "get_interface_policies",
            Self::GetAccessList(_) => "get_access_list",
            Self::EnsureVrf(_) => "ensure_vrf",
            Self::RemoveVrf(_) => "remove_vrf",
            Self::SetInterfaceVrf(_) => "set_interface_vrf",
            Self::GetVrf(_) => "get_vrf",
            Self::EnsureVrfOverlay(_) => "ensure_vrf_overlay",
            Self::RemoveVrfOverlay(_) => "remove_vrf_overlay",
            Self::GetVrfOverlay(_) => "get_vrf_overlay",
            Self::EnsureBgpVrf(_) => "ensure_bgp_vrf",
            Self::RemoveBgpVrf(_) => "remove_bgp_vrf",
            Self::GetBgpVrf(_) => "get_bgp_vrf",
            Self::EnsurePrefixList(_) => "ensure_prefix_list",
            Self::RemovePrefixList(_) => "remove_prefix_list",
            Self::EnsureBgpNeighbor(_) => "ensure_bgp_neighbor",
            Self::RemoveBgpNeighbor(_) => "remove_bgp_neighbor",
            Self::GetBgpNeighbor(_) => "get_bgp_neighbor",
            Self::EnsureInterfaceAddress(_) => "ensure_interface_address",
            Self::RemoveInterfaceAddress(_) => "remove_interface_address",
            Self::GetInterfaceAddresses(_) => "get_interface_addresses",
            Self::SetInterfaceLayer(_) => "set_interface_layer",
            Self::GetInterfaceLayer(_) => "get_interface_layer",
            Self::EnsureVlan(_) => "ensure_vlan",
            Self::RemoveVlan(_) => "remove_vlan",
            Self::GetVlan(_) => "get_vlan",
            Self::SetSwitchPort(_) => "set_switch_port",
            Self::GetSwitchPort(_) => "get_switch_port",
            Self::SetInterfaceAddresses(_) => "set_interface_addresses",
        }
    }

    /// Whether the operation only reads device state.
    pub const fn is_read(&self) -> bool {
        matches!(
            self,
            Self::GetInterfaceState(_)
                | Self::GetBandwidthPolicy(_)
                | Self::GetInterfacePolicies(_)
                | Self::GetAccessList(_)
                | Self::GetVrf(_)
                | Self::GetVrfOverlay(_)
                | Self::GetBgpVrf(_)
                | Self::GetBgpNeighbor(_)
                | Self::GetInterfaceAddresses(_)
                | Self::GetInterfaceLayer(_)
                | Self::GetVlan(_)
                | Self::GetSwitchPort(_)
        )
    }
}

/// The result of one [`DeviceOperation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceOutput {
    /// Result of a converging write.
    Change(Change),
    /// Result of [`GetInterfaceState`].
    AdministrativeState(AdministrativeState),
    /// Result of [`GetBandwidthPolicy`]; `None` when the policy is absent.
    BandwidthPolicy(Option<BandwidthPolicy>),
    /// Result of [`GetInterfacePolicies`].
    InterfacePolicies(InterfacePolicies),
    /// Result of [`GetAccessList`]; `None` when the list is absent.
    AccessList(Option<AccessList>),
    /// Result of [`GetVrf`]; `None` when the VRF is absent.
    Vrf(Option<Vrf>),
    /// Result of [`GetVrfOverlay`]; `None` when the VRF is local.
    VrfOverlay(Option<VrfOverlay>),
    /// Result of [`GetBgpVrf`]; `None` when the VRF has no BGP instance.
    BgpVrf(Option<BgpVrf>),
    /// Result of [`GetBgpNeighbor`]; `None` when the VRF has no such neighbour.
    BgpNeighbor(Option<BgpNeighborState>),
    /// Result of [`GetInterfaceAddresses`].
    InterfaceAddresses(Vec<InterfaceAddress>),
    /// Result of [`GetInterfaceLayer`].
    InterfaceLayer(InterfaceLayer),
    /// Result of [`GetVlan`]; `None` when the VLAN is absent.
    Vlan(Option<Vlan>),
    /// Result of [`GetSwitchPort`].
    SwitchPort(SwitchPortMode),
}

impl DeviceOutput {
    /// Acknowledged writes, zero for reads.
    pub const fn writes(&self) -> usize {
        match self {
            Self::Change(change) => change.writes(),
            _ => 0,
        }
    }
}

/// Future returned by [`DynDriver::execute`].
pub type DynFuture<'a> =
    Pin<Box<dyn Future<Output = Result<DeviceOutput, Box<dyn DeviceError>>> + Send + 'a>>;

/// Object-safe execution of the neutral operation set.
pub trait DynDriver: Send + Sync {
    /// Executes one operation.
    fn execute(&self, operation: DeviceOperation) -> DynFuture<'_>;
}

/// A driver implementing the whole neutral operation set.
///
/// Implemented automatically; it names the bounds of the blanket
/// [`DynDriver`] implementation. A driver lacking a capability still
/// implements the operation and fails it with [`ErrorKind::Unsupported`].
pub trait NeutralDriver:
    Driver
    + Execute<SetInterfaceState, Output = Change>
    + Execute<SetInterfaceDescription, Output = Change>
    + Execute<EnsureStaticRoute, Output = Change>
    + Execute<RemoveStaticRoute, Output = Change>
    + Execute<EnsureBandwidthPolicy, Output = Change>
    + Execute<RemoveBandwidthPolicy, Output = Change>
    + Execute<AttachBandwidthPolicy, Output = Change>
    + Execute<DetachBandwidthPolicy, Output = Change>
    + Execute<SetInterfaceBandwidthLimit, Output = Change>
    + Execute<RemoveInterfaceBandwidthLimit, Output = Change>
    + Execute<GetInterfaceState, Output = AdministrativeState>
    + Execute<GetBandwidthPolicy, Output = Option<BandwidthPolicy>>
    + Execute<GetInterfacePolicies, Output = InterfacePolicies>
    + Execute<EnsureAccessList, Output = Change>
    + Execute<RemoveAccessList, Output = Change>
    + Execute<GetAccessList, Output = Option<AccessList>>
    + Execute<EnsureVrf, Output = Change>
    + Execute<RemoveVrf, Output = Change>
    + Execute<SetInterfaceVrf, Output = Change>
    + Execute<GetVrf, Output = Option<Vrf>>
    + Execute<EnsureVrfOverlay, Output = Change>
    + Execute<RemoveVrfOverlay, Output = Change>
    + Execute<GetVrfOverlay, Output = Option<VrfOverlay>>
    + Execute<EnsureBgpVrf, Output = Change>
    + Execute<RemoveBgpVrf, Output = Change>
    + Execute<GetBgpVrf, Output = Option<BgpVrf>>
    + Execute<EnsurePrefixList, Output = Change>
    + Execute<RemovePrefixList, Output = Change>
    + Execute<EnsureBgpNeighbor, Output = Change>
    + Execute<RemoveBgpNeighbor, Output = Change>
    + Execute<GetBgpNeighbor, Output = Option<BgpNeighborState>>
    + Execute<EnsureInterfaceAddress, Output = Change>
    + Execute<RemoveInterfaceAddress, Output = Change>
    + Execute<GetInterfaceAddresses, Output = Vec<InterfaceAddress>>
    + Execute<SetInterfaceLayer, Output = Change>
    + Execute<GetInterfaceLayer, Output = InterfaceLayer>
    + Execute<EnsureVlan, Output = Change>
    + Execute<RemoveVlan, Output = Change>
    + Execute<GetVlan, Output = Option<Vlan>>
    + Execute<SetSwitchPort, Output = Change>
    + Execute<GetSwitchPort, Output = SwitchPortMode>
    + Execute<SetInterfaceAddresses, Output = Change>
{
}

impl<T> NeutralDriver for T where
    T: Driver
        + Execute<SetInterfaceState, Output = Change>
        + Execute<SetInterfaceDescription, Output = Change>
        + Execute<EnsureStaticRoute, Output = Change>
        + Execute<RemoveStaticRoute, Output = Change>
        + Execute<EnsureBandwidthPolicy, Output = Change>
        + Execute<RemoveBandwidthPolicy, Output = Change>
        + Execute<AttachBandwidthPolicy, Output = Change>
        + Execute<DetachBandwidthPolicy, Output = Change>
        + Execute<SetInterfaceBandwidthLimit, Output = Change>
        + Execute<RemoveInterfaceBandwidthLimit, Output = Change>
        + Execute<GetInterfaceState, Output = AdministrativeState>
        + Execute<GetBandwidthPolicy, Output = Option<BandwidthPolicy>>
        + Execute<GetInterfacePolicies, Output = InterfacePolicies>
        + Execute<EnsureAccessList, Output = Change>
        + Execute<RemoveAccessList, Output = Change>
        + Execute<GetAccessList, Output = Option<AccessList>>
        + Execute<EnsureVrf, Output = Change>
        + Execute<RemoveVrf, Output = Change>
        + Execute<SetInterfaceVrf, Output = Change>
        + Execute<GetVrf, Output = Option<Vrf>>
        + Execute<EnsureVrfOverlay, Output = Change>
        + Execute<RemoveVrfOverlay, Output = Change>
        + Execute<GetVrfOverlay, Output = Option<VrfOverlay>>
        + Execute<EnsureBgpVrf, Output = Change>
        + Execute<RemoveBgpVrf, Output = Change>
        + Execute<GetBgpVrf, Output = Option<BgpVrf>>
        + Execute<EnsurePrefixList, Output = Change>
        + Execute<RemovePrefixList, Output = Change>
        + Execute<EnsureBgpNeighbor, Output = Change>
        + Execute<RemoveBgpNeighbor, Output = Change>
        + Execute<GetBgpNeighbor, Output = Option<BgpNeighborState>>
        + Execute<EnsureInterfaceAddress, Output = Change>
        + Execute<RemoveInterfaceAddress, Output = Change>
        + Execute<GetInterfaceAddresses, Output = Vec<InterfaceAddress>>
        + Execute<SetInterfaceLayer, Output = Change>
        + Execute<GetInterfaceLayer, Output = InterfaceLayer>
        + Execute<EnsureVlan, Output = Change>
        + Execute<RemoveVlan, Output = Change>
        + Execute<GetVlan, Output = Option<Vlan>>
        + Execute<SetSwitchPort, Output = Change>
        + Execute<GetSwitchPort, Output = SwitchPortMode>
        + Execute<SetInterfaceAddresses, Output = Change>
{
}

fn boxed<E: DeviceError>(error: E) -> Box<dyn DeviceError> {
    Box::new(error)
}

impl<T: NeutralDriver> DynDriver for T {
    fn execute(&self, operation: DeviceOperation) -> DynFuture<'_> {
        Box::pin(async move {
            match operation {
                DeviceOperation::SetInterfaceState(operation) => {
                    Execute::<SetInterfaceState>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::SetInterfaceDescription(operation) => {
                    Execute::<SetInterfaceDescription>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureStaticRoute(operation) => {
                    Execute::<EnsureStaticRoute>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveStaticRoute(operation) => {
                    Execute::<RemoveStaticRoute>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureBandwidthPolicy(operation) => {
                    Execute::<EnsureBandwidthPolicy>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveBandwidthPolicy(operation) => {
                    Execute::<RemoveBandwidthPolicy>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::AttachBandwidthPolicy(operation) => {
                    Execute::<AttachBandwidthPolicy>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::DetachBandwidthPolicy(operation) => {
                    Execute::<DetachBandwidthPolicy>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::SetInterfaceBandwidthLimit(operation) => {
                    Execute::<SetInterfaceBandwidthLimit>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveInterfaceBandwidthLimit(operation) => {
                    Execute::<RemoveInterfaceBandwidthLimit>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetInterfaceState(operation) => {
                    Execute::<GetInterfaceState>::execute(self, operation)
                        .await
                        .map(DeviceOutput::AdministrativeState)
                        .map_err(boxed)
                }
                DeviceOperation::GetBandwidthPolicy(operation) => {
                    Execute::<GetBandwidthPolicy>::execute(self, operation)
                        .await
                        .map(DeviceOutput::BandwidthPolicy)
                        .map_err(boxed)
                }
                DeviceOperation::GetInterfacePolicies(operation) => {
                    Execute::<GetInterfacePolicies>::execute(self, operation)
                        .await
                        .map(DeviceOutput::InterfacePolicies)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureAccessList(operation) => {
                    Execute::<EnsureAccessList>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveAccessList(operation) => {
                    Execute::<RemoveAccessList>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetAccessList(operation) => {
                    Execute::<GetAccessList>::execute(self, operation)
                        .await
                        .map(DeviceOutput::AccessList)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureVrf(operation) => {
                    Execute::<EnsureVrf>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveVrf(operation) => {
                    Execute::<RemoveVrf>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::SetInterfaceVrf(operation) => {
                    Execute::<SetInterfaceVrf>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureVrfOverlay(operation) => {
                    Execute::<EnsureVrfOverlay>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveVrfOverlay(operation) => {
                    Execute::<RemoveVrfOverlay>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetVrfOverlay(operation) => {
                    Execute::<GetVrfOverlay>::execute(self, operation)
                        .await
                        .map(DeviceOutput::VrfOverlay)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureBgpVrf(operation) => {
                    Execute::<EnsureBgpVrf>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveBgpVrf(operation) => {
                    Execute::<RemoveBgpVrf>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetBgpVrf(operation) => {
                    Execute::<GetBgpVrf>::execute(self, operation)
                        .await
                        .map(DeviceOutput::BgpVrf)
                        .map_err(boxed)
                }
                DeviceOperation::EnsurePrefixList(operation) => {
                    Execute::<EnsurePrefixList>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemovePrefixList(operation) => {
                    Execute::<RemovePrefixList>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureBgpNeighbor(operation) => {
                    Execute::<EnsureBgpNeighbor>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveBgpNeighbor(operation) => {
                    Execute::<RemoveBgpNeighbor>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetBgpNeighbor(operation) => {
                    Execute::<GetBgpNeighbor>::execute(self, operation)
                        .await
                        .map(DeviceOutput::BgpNeighbor)
                        .map_err(boxed)
                }
                DeviceOperation::GetVrf(operation) => Execute::<GetVrf>::execute(self, operation)
                    .await
                    .map(DeviceOutput::Vrf)
                    .map_err(boxed),
                DeviceOperation::EnsureInterfaceAddress(operation) => {
                    Execute::<EnsureInterfaceAddress>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveInterfaceAddress(operation) => {
                    Execute::<RemoveInterfaceAddress>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetInterfaceAddresses(operation) => {
                    Execute::<GetInterfaceAddresses>::execute(self, operation)
                        .await
                        .map(DeviceOutput::InterfaceAddresses)
                        .map_err(boxed)
                }
                DeviceOperation::SetInterfaceLayer(operation) => {
                    Execute::<SetInterfaceLayer>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetInterfaceLayer(operation) => {
                    Execute::<GetInterfaceLayer>::execute(self, operation)
                        .await
                        .map(DeviceOutput::InterfaceLayer)
                        .map_err(boxed)
                }
                DeviceOperation::EnsureVlan(operation) => {
                    Execute::<EnsureVlan>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::RemoveVlan(operation) => {
                    Execute::<RemoveVlan>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetVlan(operation) => Execute::<GetVlan>::execute(self, operation)
                    .await
                    .map(DeviceOutput::Vlan)
                    .map_err(boxed),
                DeviceOperation::SetSwitchPort(operation) => {
                    Execute::<SetSwitchPort>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
                DeviceOperation::GetSwitchPort(operation) => {
                    Execute::<GetSwitchPort>::execute(self, operation)
                        .await
                        .map(DeviceOutput::SwitchPort)
                        .map_err(boxed)
                }
                DeviceOperation::SetInterfaceAddresses(operation) => {
                    Execute::<SetInterfaceAddresses>::execute(self, operation)
                        .await
                        .map(DeviceOutput::Change)
                        .map_err(boxed)
                }
            }
        })
    }
}

/// Runs operations in order, stopping at the first error.
///
/// Returns every output, or a [`ProgramError`] stating how far the program got
/// and how many device writes were acknowledged before the failure.
pub async fn run(
    driver: &dyn DynDriver,
    operations: Vec<DeviceOperation>,
) -> Result<Vec<DeviceOutput>, ProgramError> {
    let mut outputs = Vec::with_capacity(operations.len());
    let mut completed_writes = 0;
    for operation in operations {
        let name = operation.name();
        match driver.execute(operation).await {
            Ok(output) => {
                completed_writes += output.writes();
                outputs.push(output);
            }
            Err(source) => {
                return Err(ProgramError {
                    completed_operations: outputs.len(),
                    completed_writes: completed_writes + source.completed_writes(),
                    operation: name,
                    source,
                });
            }
        }
    }
    Ok(outputs)
}

/// The failure of a [`run`] program.
#[derive(Debug)]
pub struct ProgramError {
    /// Operations that completed before the failing one.
    pub completed_operations: usize,
    /// Device writes acknowledged before the failure, including those the
    /// failing operation reported.
    pub completed_writes: usize,
    /// Name of the failing operation, as [`DeviceOperation::name`].
    pub operation: &'static str,
    /// The driver's error.
    pub source: Box<dyn DeviceError>,
}

impl ProgramError {
    /// Classification of the driver's error.
    pub fn kind(&self) -> ErrorKind {
        self.source.kind()
    }
}

impl fmt::Display for ProgramError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "operation {} ('{}') failed ({}) after {} completed operations and {} writes",
            self.completed_operations + 1,
            self.operation,
            self.kind(),
            self.completed_operations,
            self.completed_writes
        )
    }
}

impl Error for ProgramError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.source as &(dyn Error + 'static))
    }
}
