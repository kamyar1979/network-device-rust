//! Desired state of one device, recorded from the same operations a driver
//! executes, and rendered as a neutral IaC document.
//!
//! [`DesiredStateRecorder`] is a [`Driver`] for the whole neutral operation
//! set. Instead of changing a device it records what each operation requires:
//! converging writes become present or explicitly absent entries, so the
//! rendered document states both what must exist and what must be removed.
//! The same program can therefore be applied to a device by a vendor driver,
//! or turned into a file by this recorder.

use crate::{
    AccessEntry, AccessList, AccessListName, AdministrativeState, AttachBandwidthPolicy,
    BandwidthLimit, BandwidthLimits, BandwidthPolicy, Change, DetachBandwidthPolicy, DeviceError,
    Driver, EnsureAccessList, EnsureBandwidthPolicy, EnsureStaticRoute, ErrorKind, Execute,
    GetAccessList, GetBandwidthPolicy, GetInterfacePolicies, GetInterfaceState, InterfaceName,
    InterfacePolicies, PolicyAttachment, PolicyName, PolicyScope, RemoveAccessList,
    RemoveBandwidthPolicy, RemoveInterfaceBandwidthLimit, RemoveStaticRoute,
    SetInterfaceBandwidthLimit, SetInterfaceDescription, SetInterfaceState, StaticRoute,
};
use crate::{
    AddressFamily, BgpNeighbor, BgpNeighborState, BgpSessionState, EnsureBgpNeighbor,
    EnsurePrefixList, GetBgpNeighbor, PrefixList, PrefixListName, RemoveBgpNeighbor,
    RemovePrefixList,
};
use crate::{
    BgpVrf, EnsureBgpVrf, EnsureInterfaceAddress, EnsureVrf, EnsureVrfOverlay, GetBgpVrf,
    GetInterfaceAddresses, GetInterfaceLayer, GetVrf, GetVrfOverlay, InterfaceAddress,
    InterfaceLayer, RemoveBgpVrf, RemoveInterfaceAddress, RemoveVrf, RemoveVrfOverlay,
    SetInterfaceLayer, SetInterfaceVrf, StaticRouteKey, Vrf, VrfMembership, VrfName, VrfOverlay,
};
use crate::{
    EnsureVlan, GetSwitchPort, GetVlan, RemoveVlan, SetInterfaceAddresses, SetSwitchPort,
    SwitchPortMode, Vlan, VlanId,
};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Schema identifier written into every rendered document.
pub const DESIRED_STATE_SCHEMA: &str = "network-device.desired-state/8";

/// Whether an entry must exist or must be absent.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Presence {
    /// The entry must exist.
    Present,
    /// The entry must not exist.
    Absent,
}

/// A bandwidth policy that must exist with these limits, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyState {
    /// The policy must exist exactly like this.
    Present(BandwidthPolicy),
    /// The policy must be absent.
    Absent,
}

/// An access list that must exist with these entries, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccessListState {
    /// The list must exist exactly like this.
    Present(AccessList),
    /// The list must be absent.
    Absent,
}

/// A VRF that must exist exactly like this, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VrfState {
    /// The VRF must exist exactly like this.
    Present(Vrf),
    /// The VRF must be absent.
    Absent,
}

/// A VRF overlay that must exist exactly like this, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VrfOverlayState {
    /// The VRF must be carried exactly like this.
    Present(VrfOverlay),
    /// The VRF must be local to the device.
    Absent,
}

/// A VRF's BGP instance that must exist exactly like this, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BgpVrfState {
    /// The instance must exist exactly like this.
    Present(BgpVrf),
    /// The VRF must have no BGP instance.
    Absent,
}

/// A prefix list that must exist with these entries, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrefixListState {
    /// The list must exist exactly like this.
    Present(PrefixList),
    /// The list must be absent.
    Absent,
}

/// A BGP neighbour that must exist with these settings, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BgpNeighborRecord {
    /// The neighbour must exist exactly like this.
    Present {
        /// Settings of the neighbour.
        neighbor: BgpNeighbor,
        /// Whether the session uses a password. The password itself is not
        /// recorded, so a change of password alone is not seen as a change.
        password_protected: bool,
    },
    /// The VRF must have no neighbour at this address.
    Absent,
}

/// A static route that must exist with this distance and tag, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StaticRouteState {
    /// The route must exist exactly like this.
    Present(StaticRoute),
    /// No route with this identity may remain.
    Absent,
}

/// A VLAN that must exist exactly like this, or must be absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlanState {
    /// The VLAN must exist exactly like this.
    Present(Vlan),
    /// The VLAN must be absent.
    Absent,
}

/// An interface address that must be configured with this prefix length and
/// role, or must be absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressState {
    /// The interface must hold the address exactly like this.
    Present(InterfaceAddress),
    /// The interface must not hold the address.
    Absent,
}

/// A direct interface rate limit that must exist with these limits, or must be absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitState {
    /// The interface must be rate-limited like this.
    Present(BandwidthLimits),
    /// No direct rate limit may remain.
    Absent,
}

/// The desired state of one interface.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InterfaceState {
    /// Administrative state, when the program sets one.
    pub administrative_state: Option<AdministrativeState>,
    /// Description, when the program sets one.
    pub description: Option<String>,
    /// Layer the interface forwards at, when the program sets one.
    pub layer: Option<InterfaceLayer>,
    /// How the switch port carries VLANs, when the program sets it.
    pub switch_port: Option<SwitchPortMode>,
    /// Predefined policies attached (or detached) per scope.
    pub attachments: BTreeMap<(PolicyName, PolicyScope), Presence>,
    /// Direct rate limit, for devices enforcing without policies.
    pub bandwidth_limit: Option<LimitState>,
    /// Routing table the interface forwards in, when the program sets one.
    pub vrf: Option<VrfMembership>,
    /// Layer-3 addresses that must be configured or absent, by IP address.
    pub addresses: BTreeMap<IpAddr, AddressState>,
    /// Whether the present addresses are the interface's complete set, so any
    /// other address must be removed.
    pub addresses_exact: bool,
}

/// The desired state of one device.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DesiredState {
    /// Identifier of the device the state is for.
    pub device: String,
    /// Bandwidth policies defined on (or removed from) the device.
    pub policies: BTreeMap<PolicyName, PolicyState>,
    /// Access lists defined on (or removed from) the device.
    pub access_lists: BTreeMap<AccessListName, AccessListState>,
    /// Interfaces the program configures.
    pub interfaces: BTreeMap<InterfaceName, InterfaceState>,
    /// VRFs defined on (or removed from) the device.
    pub vrfs: BTreeMap<VrfName, VrfState>,
    /// Overlays carrying VRFs between devices, by VRF.
    pub vrf_overlays: BTreeMap<VrfName, VrfOverlayState>,
    /// BGP instances of VRFs, by VRF.
    pub bgp_vrfs: BTreeMap<VrfName, BgpVrfState>,
    /// Prefix lists defined on (or removed from) the device, by family and name.
    pub prefix_lists: BTreeMap<(AddressFamily, PrefixListName), PrefixListState>,
    /// BGP neighbours, by VRF and address.
    pub bgp_neighbors: BTreeMap<(VrfName, IpAddr), BgpNeighborRecord>,
    /// VLANs defined on (or removed from) the device.
    pub vlans: BTreeMap<VlanId, VlanState>,
    /// Static routes that must exist or be absent, by identity.
    pub static_routes: BTreeMap<StaticRouteKey, StaticRouteState>,
}

impl DesiredState {
    /// Creates an empty desired state for one device.
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            ..Self::default()
        }
    }

    /// Renders the state as a neutral IaC document: pretty-printed JSON with
    /// [`DESIRED_STATE_SCHEMA`], keys in a fixed order and entries sorted, so
    /// the same state always renders the same bytes.
    pub fn to_json(&self) -> String {
        let document = Json::Object(vec![
            ("schema", Json::from(DESIRED_STATE_SCHEMA)),
            ("device", Json::from(self.device.as_str())),
            (
                "policies",
                Json::Array(
                    self.policies
                        .iter()
                        .map(|(name, state)| match state {
                            PolicyState::Present(policy) => Json::Object(vec![
                                ("name", Json::from(name.as_str())),
                                ("ensure", Json::from("present")),
                                ("ingress", limit_json(policy.limits.ingress())),
                                ("egress", limit_json(policy.limits.egress())),
                            ]),
                            PolicyState::Absent => Json::Object(vec![
                                ("name", Json::from(name.as_str())),
                                ("ensure", Json::from("absent")),
                            ]),
                        })
                        .collect(),
                ),
            ),
            (
                "access_lists",
                Json::Array(
                    self.access_lists
                        .iter()
                        .map(|(name, state)| match state {
                            AccessListState::Present(list) => Json::Object(vec![
                                ("name", Json::from(name.as_str())),
                                ("ensure", Json::from("present")),
                                (
                                    "entries",
                                    Json::Array(list.entries().iter().map(entry_json).collect()),
                                ),
                            ]),
                            AccessListState::Absent => Json::Object(vec![
                                ("name", Json::from(name.as_str())),
                                ("ensure", Json::from("absent")),
                            ]),
                        })
                        .collect(),
                ),
            ),
            (
                "vrfs",
                Json::Array(
                    self.vrfs
                        .iter()
                        .map(|(name, state)| match state {
                            VrfState::Present(vrf) => Json::Object(vec![
                                ("name", Json::from(name.as_str())),
                                ("ensure", Json::from("present")),
                                (
                                    "route_distinguisher",
                                    vrf.distinguisher()
                                        .map_or(Json::Null, |rd| Json::String(rd.to_string())),
                                ),
                                (
                                    "import_targets",
                                    Json::Array(
                                        vrf.imports()
                                            .iter()
                                            .map(|rt| Json::String(rt.to_string()))
                                            .collect(),
                                    ),
                                ),
                                (
                                    "export_targets",
                                    Json::Array(
                                        vrf.exports()
                                            .iter()
                                            .map(|rt| Json::String(rt.to_string()))
                                            .collect(),
                                    ),
                                ),
                                (
                                    "address_families",
                                    Json::Array(
                                        vrf.address_families()
                                            .iter()
                                            .map(|family| Json::from(family.as_str()))
                                            .collect(),
                                    ),
                                ),
                            ]),
                            VrfState::Absent => Json::Object(vec![
                                ("name", Json::from(name.as_str())),
                                ("ensure", Json::from("absent")),
                            ]),
                        })
                        .collect(),
                ),
            ),
            (
                "vrf_overlays",
                Json::Array(
                    self.vrf_overlays
                        .iter()
                        .map(|(name, state)| match state {
                            VrfOverlayState::Present(overlay) => Json::Object(vec![
                                ("vrf", Json::from(name.as_str())),
                                ("ensure", Json::from("present")),
                                ("vni", Json::Number(u64::from(overlay.vni().get()))),
                                (
                                    "import_targets",
                                    Json::Array(
                                        overlay
                                            .imports()
                                            .iter()
                                            .map(|rt| Json::String(rt.to_string()))
                                            .collect(),
                                    ),
                                ),
                                (
                                    "export_targets",
                                    Json::Array(
                                        overlay
                                            .exports()
                                            .iter()
                                            .map(|rt| Json::String(rt.to_string()))
                                            .collect(),
                                    ),
                                ),
                            ]),
                            VrfOverlayState::Absent => Json::Object(vec![
                                ("vrf", Json::from(name.as_str())),
                                ("ensure", Json::from("absent")),
                            ]),
                        })
                        .collect(),
                ),
            ),
            (
                "bgp_vrfs",
                Json::Array(
                    self.bgp_vrfs
                        .iter()
                        .map(|(name, state)| match state {
                            BgpVrfState::Present(instance) => Json::Object(vec![
                                ("vrf", Json::from(name.as_str())),
                                ("ensure", Json::from("present")),
                                (
                                    "local_asn",
                                    Json::Number(u64::from(instance.local_asn().get())),
                                ),
                                (
                                    "address_families",
                                    Json::Array(
                                        instance
                                            .address_families()
                                            .iter()
                                            .map(|family| Json::from(family.as_str()))
                                            .collect(),
                                    ),
                                ),
                                ("overlay", Json::Bool(instance.uses_overlay())),
                            ]),
                            BgpVrfState::Absent => Json::Object(vec![
                                ("vrf", Json::from(name.as_str())),
                                ("ensure", Json::from("absent")),
                            ]),
                        })
                        .collect(),
                ),
            ),
            (
                "prefix_lists",
                Json::Array(
                    self.prefix_lists
                        .iter()
                        .map(|((family, name), state)| prefix_list_json(*family, name, state))
                        .collect(),
                ),
            ),
            (
                "bgp_neighbors",
                Json::Array(
                    self.bgp_neighbors
                        .iter()
                        .map(|((vrf, peer), state)| bgp_neighbor_json(vrf, *peer, state))
                        .collect(),
                ),
            ),
            (
                "vlans",
                Json::Array(
                    self.vlans
                        .iter()
                        .map(|(id, state)| match state {
                            VlanState::Present(vlan) => Json::Object(vec![
                                ("id", Json::Number(u64::from(id.get()))),
                                ("ensure", Json::from("present")),
                                (
                                    "name",
                                    vlan.name()
                                        .map_or(Json::Null, |name| Json::from(name.as_str())),
                                ),
                            ]),
                            VlanState::Absent => Json::Object(vec![
                                ("id", Json::Number(u64::from(id.get()))),
                                ("ensure", Json::from("absent")),
                            ]),
                        })
                        .collect(),
                ),
            ),
            (
                "interfaces",
                Json::Array(
                    self.interfaces
                        .iter()
                        .map(|(name, interface)| interface_json(name, interface))
                        .collect(),
                ),
            ),
            (
                "static_routes",
                Json::Array(
                    self.static_routes
                        .iter()
                        .map(|(key, state)| {
                            let mut fields = vec![
                                (
                                    "vrf",
                                    key.vrf().map_or(Json::Null, |vrf| Json::from(vrf.as_str())),
                                ),
                                ("destination", Json::String(key.destination().to_string())),
                                ("next_hop", Json::String(key.next_hop().to_string())),
                            ];
                            match state {
                                StaticRouteState::Present(route) => {
                                    fields.push(("ensure", Json::from("present")));
                                    fields.push((
                                        "distance",
                                        Json::Number(u64::from(
                                            route.administrative_distance().get(),
                                        )),
                                    ));
                                    fields.push((
                                        "tag",
                                        route
                                            .route_tag()
                                            .map_or(Json::Null, |tag| Json::Number(u64::from(tag))),
                                    ));
                                }
                                StaticRouteState::Absent => {
                                    fields.push(("ensure", Json::from("absent")));
                                }
                            }
                            Json::Object(fields)
                        })
                        .collect(),
                ),
            ),
        ]);
        let mut output = String::new();
        document.write(&mut output, 0);
        output.push('\n');
        output
    }

    fn interface(&mut self, name: &InterfaceName) -> &mut InterfaceState {
        self.interfaces.entry(name.clone()).or_default()
    }
}

fn prefix_list_json(family: AddressFamily, name: &PrefixListName, state: &PrefixListState) -> Json {
    let mut fields = vec![
        ("name", Json::from(name.as_str())),
        ("address_family", Json::from(family.as_str())),
    ];
    match state {
        PrefixListState::Present(list) => {
            fields.push(("ensure", Json::from("present")));
            fields.push((
                "entries",
                Json::Array(
                    list.entries()
                        .iter()
                        .map(|entry| {
                            Json::Object(vec![
                                ("network", Json::String(entry.network().to_string())),
                                ("longest", Json::Number(u64::from(entry.longest()))),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        PrefixListState::Absent => fields.push(("ensure", Json::from("absent"))),
    }
    Json::Object(fields)
}

fn bgp_neighbor_json(vrf: &VrfName, peer: IpAddr, state: &BgpNeighborRecord) -> Json {
    let mut fields = vec![
        ("vrf", Json::from(vrf.as_str())),
        ("peer", Json::String(peer.to_string())),
    ];
    match state {
        BgpNeighborRecord::Present {
            neighbor,
            password_protected,
        } => {
            let limit = neighbor.limit();
            fields.extend([
                ("ensure", Json::from("present")),
                (
                    "peer_asn",
                    Json::Number(u64::from(neighbor.peer_asn().get())),
                ),
                ("accept", Json::from(neighbor.accept().as_str())),
                (
                    "maximum_prefixes",
                    Json::Number(u64::from(limit.maximum.get())),
                ),
                (
                    "restart_after_minutes",
                    Json::Number(u64::from(limit.restart_after_minutes.get())),
                ),
                ("advertise", Json::from(neighbor.advertisement().as_str())),
                ("as_override", Json::Bool(neighbor.overrides_as())),
                ("password_protected", Json::Bool(*password_protected)),
                (
                    "description",
                    neighbor.description_text().map_or(Json::Null, Json::from),
                ),
            ]);
        }
        BgpNeighborRecord::Absent => fields.push(("ensure", Json::from("absent"))),
    }
    Json::Object(fields)
}

fn presence_json(presence: Presence) -> Json {
    Json::from(match presence {
        Presence::Present => "present",
        Presence::Absent => "absent",
    })
}

fn limit_json(limit: Option<BandwidthLimit>) -> Json {
    match limit {
        None => Json::Null,
        Some(limit) => Json::Object(vec![
            ("rate_bps", Json::Number(limit.rate.get())),
            (
                "burst_bytes",
                limit
                    .burst
                    .map_or(Json::Null, |burst| Json::Number(burst.get())),
            ),
        ]),
    }
}

fn entry_json(entry: &AccessEntry) -> Json {
    let prefix = |prefix: Option<crate::IpPrefix>| {
        prefix.map_or(Json::Null, |prefix| Json::String(prefix.to_string()))
    };
    Json::Object(vec![
        ("source", prefix(entry.source())),
        ("destination", prefix(entry.destination())),
    ])
}

fn interface_json(name: &InterfaceName, interface: &InterfaceState) -> Json {
    Json::Object(vec![
        ("name", Json::from(name.as_str())),
        (
            "administrative_state",
            interface.administrative_state.map_or(Json::Null, |state| {
                Json::from(match state {
                    AdministrativeState::Enabled => "enabled",
                    AdministrativeState::Disabled => "disabled",
                })
            }),
        ),
        (
            "description",
            interface
                .description
                .as_deref()
                .map_or(Json::Null, Json::from),
        ),
        (
            "layer",
            interface
                .layer
                .map_or(Json::Null, |layer| Json::from(layer.as_str())),
        ),
        (
            "switch_port",
            match &interface.switch_port {
                None => Json::Null,
                Some(SwitchPortMode::Access { vlan }) => Json::Object(vec![
                    ("mode", Json::from("access")),
                    ("vlan", Json::Number(u64::from(vlan.get()))),
                ]),
                Some(SwitchPortMode::Trunk { native, allowed }) => Json::Object(vec![
                    ("mode", Json::from("trunk")),
                    ("native_vlan", Json::Number(u64::from(native.get()))),
                    ("allowed_vlans", Json::String(allowed.to_string())),
                ]),
            },
        ),
        (
            "attachments",
            Json::Array(
                interface
                    .attachments
                    .iter()
                    .map(|((name, scope), presence)| {
                        Json::Object(vec![
                            ("policy", Json::from(name.as_str())),
                            (
                                "access_list",
                                match scope {
                                    PolicyScope::Interface => Json::Null,
                                    PolicyScope::AccessList(list) => Json::from(list.as_str()),
                                },
                            ),
                            ("ensure", presence_json(*presence)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "bandwidth_limit",
            match interface.bandwidth_limit {
                None => Json::Null,
                Some(LimitState::Present(limits)) => Json::Object(vec![
                    ("ensure", Json::from("present")),
                    ("ingress", limit_json(limits.ingress())),
                    ("egress", limit_json(limits.egress())),
                ]),
                Some(LimitState::Absent) => Json::Object(vec![("ensure", Json::from("absent"))]),
            },
        ),
        (
            "routing_table",
            match &interface.vrf {
                None => Json::Null,
                Some(VrfMembership::Global) => Json::from("global"),
                Some(VrfMembership::Vrf(name)) => {
                    Json::Object(vec![("vrf", Json::from(name.as_str()))])
                }
            },
        ),
        (
            "addresses",
            Json::Array(
                interface
                    .addresses
                    .iter()
                    .map(|(address, state)| match state {
                        AddressState::Present(present) => Json::Object(vec![
                            ("address", Json::from(address.to_string().as_str())),
                            ("ensure", Json::from("present")),
                            (
                                "prefix_length",
                                Json::Number(u64::from(present.prefix_length())),
                            ),
                            (
                                "role",
                                match (address.is_ipv4(), present.is_secondary()) {
                                    (false, _) => Json::Null,
                                    (true, false) => Json::from("primary"),
                                    (true, true) => Json::from("secondary"),
                                },
                            ),
                        ]),
                        AddressState::Absent => Json::Object(vec![
                            ("address", Json::from(address.to_string().as_str())),
                            ("ensure", Json::from("absent")),
                        ]),
                    })
                    .collect(),
            ),
        ),
        ("addresses_exact", Json::Bool(interface.addresses_exact)),
    ])
}

/// Records a program into a [`DesiredState`] instead of changing a device.
///
/// Writes report one write when they changed the recorded state and
/// [`Change::Unchanged`] when it already matched. Reads answer from the
/// recorded state.
#[derive(Debug, Default)]
pub struct DesiredStateRecorder {
    state: Mutex<DesiredState>,
}

impl DesiredStateRecorder {
    /// Starts recording the desired state of one device.
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            state: Mutex::new(DesiredState::new(device)),
        }
    }

    /// Returns a copy of the state recorded so far.
    pub fn state(&self) -> DesiredState {
        self.lock().clone()
    }

    /// Finishes recording and returns the state.
    pub fn into_state(self) -> DesiredState {
        self.state
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock(&self) -> MutexGuard<'_, DesiredState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, update: impl FnOnce(&mut DesiredState) -> bool) -> Change {
        Change::from_writes(usize::from(update(&mut self.lock())))
    }
}

/// Replaces `slot` with `value`, reporting whether it changed.
fn set<T: PartialEq>(slot: &mut T, value: T) -> bool {
    if *slot == value {
        false
    } else {
        *slot = value;
        true
    }
}

/// Inserts `value` under `key`, reporting whether the map changed.
fn put<K: Ord, V: PartialEq>(map: &mut BTreeMap<K, V>, key: K, value: V) -> bool {
    if map.get(&key) == Some(&value) {
        false
    } else {
        map.insert(key, value);
        true
    }
}

/// A read the recorded program did not describe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotDescribed {
    what: String,
}

impl NotDescribed {
    /// Returns what the program did not describe.
    pub fn what(&self) -> &str {
        &self.what
    }
}

impl fmt::Display for NotDescribed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the recorded program does not describe {}",
            self.what
        )
    }
}

impl std::error::Error for NotDescribed {}

impl DeviceError for NotDescribed {
    fn kind(&self) -> ErrorKind {
        ErrorKind::Rejected
    }
}

impl Driver for DesiredStateRecorder {
    type Error = NotDescribed;
}

macro_rules! recorded {
    ($operation:ty, |$state:ident, $op:ident| $update:expr) => {
        impl Execute<$operation> for DesiredStateRecorder {
            type Output = Change;

            #[allow(clippy::manual_async_fn)]
            fn execute<'a>(
                &'a self,
                $op: $operation,
            ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
                async move { Ok(self.record(|$state| $update)) }
            }
        }
    };
}

recorded!(SetInterfaceState, |state, op| set(
    &mut state.interface(&op.interface).administrative_state,
    Some(op.state)
));
recorded!(SetInterfaceDescription, |state, op| set(
    &mut state.interface(&op.interface).description,
    Some(op.description)
));
recorded!(EnsureStaticRoute, |state, op| put(
    &mut state.static_routes,
    op.route.key().clone(),
    StaticRouteState::Present(op.route)
));
recorded!(RemoveStaticRoute, |state, op| put(
    &mut state.static_routes,
    op.route,
    StaticRouteState::Absent
));
recorded!(EnsureVrf, |state, op| put(
    &mut state.vrfs,
    op.vrf.name().clone(),
    VrfState::Present(op.vrf)
));
recorded!(RemoveVrf, |state, op| put(
    &mut state.vrfs,
    op.name,
    VrfState::Absent
));
recorded!(EnsureVrfOverlay, |state, op| put(
    &mut state.vrf_overlays,
    op.overlay.vrf().clone(),
    VrfOverlayState::Present(op.overlay)
));
recorded!(RemoveVrfOverlay, |state, op| put(
    &mut state.vrf_overlays,
    op.vrf,
    VrfOverlayState::Absent
));
recorded!(EnsureBgpVrf, |state, op| put(
    &mut state.bgp_vrfs,
    op.instance.vrf().clone(),
    BgpVrfState::Present(op.instance)
));
recorded!(RemoveBgpVrf, |state, op| put(
    &mut state.bgp_vrfs,
    op.vrf,
    BgpVrfState::Absent
));
recorded!(EnsurePrefixList, |state, op| put(
    &mut state.prefix_lists,
    (op.list.family(), op.list.name().clone()),
    PrefixListState::Present(op.list)
));
recorded!(RemovePrefixList, |state, op| put(
    &mut state.prefix_lists,
    (op.family, op.name),
    PrefixListState::Absent
));
recorded!(EnsureBgpNeighbor, |state, op| put(
    &mut state.bgp_neighbors,
    (op.neighbor.vrf().clone(), op.neighbor.peer()),
    BgpNeighborRecord::Present {
        password_protected: op.password.is_some(),
        neighbor: op.neighbor,
    }
));
recorded!(RemoveBgpNeighbor, |state, op| put(
    &mut state.bgp_neighbors,
    (op.vrf, op.peer),
    BgpNeighborRecord::Absent
));
recorded!(EnsureVlan, |state, op| put(
    &mut state.vlans,
    op.vlan.id(),
    VlanState::Present(op.vlan)
));
recorded!(RemoveVlan, |state, op| put(
    &mut state.vlans,
    op.id,
    VlanState::Absent
));
recorded!(SetSwitchPort, |state, op| set(
    &mut state.interface(&op.interface).switch_port,
    Some(op.mode)
));
recorded!(SetInterfaceLayer, |state, op| set(
    &mut state.interface(&op.interface).layer,
    Some(op.layer)
));
recorded!(SetInterfaceVrf, |state, op| set(
    &mut state.interface(&op.interface).vrf,
    Some(op.membership)
));

recorded!(EnsureInterfaceAddress, |state, op| {
    let addresses = &mut state.interface(&op.interface).addresses;
    let mut changed = false;
    if op.address.is_primary_ipv4() {
        // An interface has one primary IPv4 address: the new one replaces it.
        for (address, entry) in addresses.iter_mut() {
            if *address != op.address.address()
                && matches!(entry, AddressState::Present(other) if other.is_primary_ipv4())
            {
                *entry = AddressState::Absent;
                changed = true;
            }
        }
    }
    put(
        addresses,
        op.address.address(),
        AddressState::Present(op.address),
    ) || changed
});
recorded!(SetInterfaceAddresses, |state, op| {
    let interface = state.interface(&op.interface);
    let mut changed = set(&mut interface.addresses_exact, true);
    for (address, entry) in interface.addresses.iter_mut() {
        if !op.addresses.contains_ip(*address) && *entry != AddressState::Absent {
            *entry = AddressState::Absent;
            changed = true;
        }
    }
    for address in op.addresses.iter() {
        changed |= put(
            &mut interface.addresses,
            address.address(),
            AddressState::Present(address),
        );
    }
    changed
});
recorded!(RemoveInterfaceAddress, |state, op| put(
    &mut state.interface(&op.interface).addresses,
    op.address,
    AddressState::Absent
));

impl Execute<GetInterfaceAddresses> for DesiredStateRecorder {
    type Output = Vec<InterfaceAddress>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetInterfaceAddresses,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let state = self.lock();
            let addresses = state
                .interfaces
                .get(&operation.interface)
                .map(|interface| &interface.addresses)
                .filter(|addresses| !addresses.is_empty())
                .ok_or_else(|| NotDescribed {
                    what: format!("the addresses of {}", operation.interface),
                })?;
            Ok(addresses
                .values()
                .filter_map(|state| match state {
                    AddressState::Present(address) => Some(*address),
                    AddressState::Absent => None,
                })
                .collect())
        }
    }
}

impl Execute<GetInterfaceLayer> for DesiredStateRecorder {
    type Output = InterfaceLayer;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetInterfaceLayer,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            self.lock()
                .interfaces
                .get(&operation.interface)
                .and_then(|interface| interface.layer)
                .ok_or_else(|| NotDescribed {
                    what: format!("the layer of {}", operation.interface),
                })
        }
    }
}

impl Execute<GetVlan> for DesiredStateRecorder {
    type Output = Option<Vlan>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetVlan,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            Ok(match self.lock().vlans.get(&operation.id) {
                Some(VlanState::Present(vlan)) => Some(vlan.clone()),
                _ => None,
            })
        }
    }
}

impl Execute<GetSwitchPort> for DesiredStateRecorder {
    type Output = SwitchPortMode;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetSwitchPort,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            self.lock()
                .interfaces
                .get(&operation.interface)
                .and_then(|interface| interface.switch_port.clone())
                .ok_or_else(|| NotDescribed {
                    what: format!("the switch port settings of {}", operation.interface),
                })
        }
    }
}

impl Execute<GetVrfOverlay> for DesiredStateRecorder {
    type Output = Option<VrfOverlay>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetVrfOverlay,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            Ok(match self.lock().vrf_overlays.get(&operation.vrf) {
                Some(VrfOverlayState::Present(present)) => Some(present.clone()),
                _ => None,
            })
        }
    }
}

impl Execute<GetBgpVrf> for DesiredStateRecorder {
    type Output = Option<BgpVrf>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetBgpVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            Ok(match self.lock().bgp_vrfs.get(&operation.vrf) {
                Some(BgpVrfState::Present(present)) => Some(present.clone()),
                _ => None,
            })
        }
    }
}

/// A recorded neighbour has no session, so its state reads as idle.
impl Execute<GetBgpNeighbor> for DesiredStateRecorder {
    type Output = Option<BgpNeighborState>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetBgpNeighbor,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let state = self.lock();
            Ok(
                match state.bgp_neighbors.get(&(operation.vrf, operation.peer)) {
                    Some(BgpNeighborRecord::Present {
                        neighbor,
                        password_protected,
                    }) => Some(BgpNeighborState {
                        settings: Some(neighbor.clone()),
                        password_protected: *password_protected,
                        session: BgpSessionState::Idle,
                        accepted_prefixes: None,
                    }),
                    _ => None,
                },
            )
        }
    }
}

impl Execute<GetVrf> for DesiredStateRecorder {
    type Output = Option<Vrf>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            Ok(match self.lock().vrfs.get(&operation.name) {
                Some(VrfState::Present(vrf)) => Some(vrf.clone()),
                _ => None,
            })
        }
    }
}
recorded!(EnsureBandwidthPolicy, |state, op| put(
    &mut state.policies,
    op.policy.name.clone(),
    PolicyState::Present(op.policy)
));
recorded!(RemoveBandwidthPolicy, |state, op| put(
    &mut state.policies,
    op.name,
    PolicyState::Absent
));
recorded!(AttachBandwidthPolicy, |state, op| put(
    &mut state.interface(&op.interface).attachments,
    (op.name, op.scope),
    Presence::Present
));
recorded!(DetachBandwidthPolicy, |state, op| put(
    &mut state.interface(&op.interface).attachments,
    (op.name, op.scope),
    Presence::Absent
));
recorded!(EnsureAccessList, |state, op| put(
    &mut state.access_lists,
    op.list.name().clone(),
    AccessListState::Present(op.list)
));
recorded!(RemoveAccessList, |state, op| put(
    &mut state.access_lists,
    op.name,
    AccessListState::Absent
));
recorded!(SetInterfaceBandwidthLimit, |state, op| set(
    &mut state.interface(&op.interface).bandwidth_limit,
    Some(LimitState::Present(op.limits))
));
recorded!(RemoveInterfaceBandwidthLimit, |state, op| set(
    &mut state.interface(&op.interface).bandwidth_limit,
    Some(LimitState::Absent)
));

impl Execute<GetInterfaceState> for DesiredStateRecorder {
    type Output = AdministrativeState;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetInterfaceState,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            self.lock()
                .interfaces
                .get(&operation.interface)
                .and_then(|interface| interface.administrative_state)
                .ok_or_else(|| NotDescribed {
                    what: format!("the administrative state of {}", operation.interface),
                })
        }
    }
}

impl Execute<GetBandwidthPolicy> for DesiredStateRecorder {
    type Output = Option<BandwidthPolicy>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetBandwidthPolicy,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            Ok(match self.lock().policies.get(&operation.name) {
                Some(PolicyState::Present(policy)) => Some(policy.clone()),
                _ => None,
            })
        }
    }
}

impl Execute<GetAccessList> for DesiredStateRecorder {
    type Output = Option<AccessList>;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetAccessList,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            Ok(match self.lock().access_lists.get(&operation.name) {
                Some(AccessListState::Present(list)) => Some(list.clone()),
                _ => None,
            })
        }
    }
}

impl Execute<GetInterfacePolicies> for DesiredStateRecorder {
    type Output = InterfacePolicies;

    #[allow(clippy::manual_async_fn)]
    fn execute<'a>(
        &'a self,
        operation: GetInterfacePolicies,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let state = self.lock();
            let Some(interface) = state.interfaces.get(&operation.interface) else {
                return Ok(InterfacePolicies::default());
            };
            Ok(InterfacePolicies {
                attachments: interface
                    .attachments
                    .iter()
                    .filter(|(_, presence)| **presence == Presence::Present)
                    .map(|((name, scope), _)| PolicyAttachment {
                        name: name.clone(),
                        scope: scope.clone(),
                    })
                    .collect(),
                bandwidth_limit: match interface.bandwidth_limit {
                    Some(LimitState::Present(limits)) => Some(limits),
                    _ => None,
                },
            })
        }
    }
}

/// Minimal JSON value with deterministic, pretty-printed output.
enum Json {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl Json {
    fn write(&self, output: &mut String, indent: usize) {
        match self {
            Self::Null => output.push_str("null"),
            Self::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
            Self::Number(value) => {
                let _ = write!(output, "{value}");
            }
            Self::String(value) => write_string(output, value),
            Self::Array(items) if items.is_empty() => output.push_str("[]"),
            Self::Array(items) => {
                output.push('[');
                for (index, item) in items.iter().enumerate() {
                    output.push_str(if index == 0 { "\n" } else { ",\n" });
                    push_indent(output, indent + 1);
                    item.write(output, indent + 1);
                }
                output.push('\n');
                push_indent(output, indent);
                output.push(']');
            }
            Self::Object(fields) if fields.is_empty() => output.push_str("{}"),
            Self::Object(fields) => {
                output.push('{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    output.push_str(if index == 0 { "\n" } else { ",\n" });
                    push_indent(output, indent + 1);
                    write_string(output, key);
                    output.push_str(": ");
                    value.write(output, indent + 1);
                }
                output.push('\n');
                push_indent(output, indent);
                output.push('}');
            }
        }
    }
}

fn push_indent(output: &mut String, indent: usize) {
    for _ in 0..indent {
        output.push_str("  ");
    }
}

fn write_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            control if control.is_control() => {
                let _ = write!(output, "\\u{:04x}", u32::from(control));
            }
            other => output.push(other),
        }
    }
    output.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BitsPerSecond, BurstBytes, DeviceOperation, DeviceOutput, run};
    use std::net::{IpAddr, Ipv4Addr};

    fn list_name() -> AccessListName {
        AccessListName::new("list-1").unwrap()
    }

    fn list() -> AccessList {
        AccessList::new(
            list_name(),
            vec![
                AccessEntry::from_source("192.0.2.20/32".parse().unwrap()),
                AccessEntry::to_destination("192.0.2.20/32".parse().unwrap()),
            ],
        )
        .unwrap()
    }
    use std::num::NonZeroU64;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("test future unexpectedly yielded"),
        }
    }

    fn rate(value: u64) -> BitsPerSecond {
        BitsPerSecond::new(NonZeroU64::new(value).unwrap())
    }

    fn name(value: &str) -> PolicyName {
        PolicyName::new(value).unwrap()
    }

    fn port() -> InterfaceName {
        InterfaceName::new("Ethernet1/1").unwrap()
    }

    fn list_scope() -> PolicyScope {
        PolicyScope::AccessList(list_name())
    }

    fn limits() -> BandwidthLimits {
        BandwidthLimits::new(
            Some(BandwidthLimit::new(rate(10_000_000))),
            Some(
                BandwidthLimit::new(rate(20_000_000))
                    .burst(BurstBytes::new(NonZeroU64::new(1_500_000).unwrap())),
            ),
        )
        .unwrap()
    }

    fn throttle() -> BandwidthPolicy {
        BandwidthPolicy::new(name("throttle"), limits())
    }

    fn program() -> Vec<DeviceOperation> {
        vec![
            DeviceOperation::EnsureBandwidthPolicy(EnsureBandwidthPolicy::new(throttle())),
            DeviceOperation::EnsureAccessList(EnsureAccessList::new(list())),
            DeviceOperation::AttachBandwidthPolicy(AttachBandwidthPolicy::new(
                name("throttle"),
                port(),
                PolicyScope::Interface,
            )),
            DeviceOperation::AttachBandwidthPolicy(AttachBandwidthPolicy::new(
                name("throttle"),
                port(),
                list_scope(),
            )),
            DeviceOperation::RemoveBandwidthPolicy(RemoveBandwidthPolicy::new(name("old"))),
            DeviceOperation::SetInterfaceDescription(SetInterfaceDescription::new(
                port(),
                "uplink \"A\"\tport",
            )),
            DeviceOperation::RemoveStaticRoute(RemoveStaticRoute::new(
                crate::StaticRouteKey::new(
                    "198.51.100.0/24".parse().unwrap(),
                    crate::NextHop::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                )
                .unwrap(),
            )),
        ]
    }

    #[test]
    fn the_same_program_records_through_the_runtime_interface() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        let outputs = block_on(run(&recorder, program())).unwrap();
        assert!(outputs.iter().all(|output| output.writes() == 1));

        let state = recorder.state();
        assert_eq!(
            state.policies[&name("throttle")],
            PolicyState::Present(throttle())
        );
        assert_eq!(state.policies[&name("old")], PolicyState::Absent);
        let interface = &state.interfaces[&port()];
        assert_eq!(
            interface.attachments[&(name("throttle"), PolicyScope::Interface)],
            Presence::Present
        );
        assert_eq!(
            interface.attachments[&(name("throttle"), list_scope())],
            Presence::Present
        );
        assert_eq!(
            state.static_routes.values().next(),
            Some(&StaticRouteState::Absent)
        );
        assert_eq!(
            state.access_lists[&list_name()],
            AccessListState::Present(list())
        );
    }

    #[test]
    fn overlays_and_bgp_instances_are_recorded_and_removed() {
        use crate::{AddressFamily, Asn, DeviceOutput, Vni};
        let blue = VrfName::new("blue").unwrap();
        let overlay = VrfOverlay::new(blue.clone(), Vni::new(50100).unwrap())
            .import_targets(["65000:1".parse().unwrap()])
            .export_targets(["65000:2".parse().unwrap()]);
        let instance = BgpVrf::new(
            blue.clone(),
            Asn::new(65000).unwrap(),
            [AddressFamily::Ipv4],
        )
        .unwrap()
        .overlay(true);
        let recorder = DesiredStateRecorder::new("pe-1");
        let program = vec![
            DeviceOperation::EnsureVrfOverlay(EnsureVrfOverlay::new(overlay.clone())),
            DeviceOperation::EnsureBgpVrf(EnsureBgpVrf::new(instance.clone())),
            DeviceOperation::GetVrfOverlay(GetVrfOverlay::new(blue.clone())),
            DeviceOperation::GetBgpVrf(GetBgpVrf::new(blue.clone())),
        ];
        assert!(!program[0].is_read() && program[2].is_read() && program[3].is_read());
        let outputs = block_on(run(&recorder, program.clone())).unwrap();
        assert_eq!(outputs[2], DeviceOutput::VrfOverlay(Some(overlay)));
        assert_eq!(outputs[3], DeviceOutput::BgpVrf(Some(instance)));
        let again = block_on(run(&recorder, program)).unwrap();
        assert!(again.iter().all(|output| output.writes() == 0));
        let json = recorder.state().to_json();
        assert!(json.contains("\"vni\": 50100"));
        assert!(json.contains("\"local_asn\": 65000"));
        assert!(json.contains("\"overlay\": true"));

        let removal = vec![
            DeviceOperation::RemoveBgpVrf(RemoveBgpVrf::new(blue.clone())),
            DeviceOperation::RemoveVrfOverlay(RemoveVrfOverlay::new(blue.clone())),
            DeviceOperation::GetVrfOverlay(GetVrfOverlay::new(blue.clone())),
        ];
        let outputs = block_on(run(&recorder, removal)).unwrap();
        assert_eq!(outputs[2], DeviceOutput::VrfOverlay(None));
        let state = recorder.into_state();
        assert_eq!(state.vrf_overlays[&blue], VrfOverlayState::Absent);
        assert_eq!(state.bgp_vrfs[&blue], BgpVrfState::Absent);
    }

    #[test]
    fn bgp_neighbours_and_their_filters_are_recorded_without_the_password() {
        use crate::{Asn, BgpAdvertisement, BgpPassword, PrefixLimit, PrefixMatch};
        use std::num::{NonZeroU16, NonZeroU32};
        let blue = VrfName::new("blue").unwrap();
        let peer: IpAddr = "192.0.2.2".parse().unwrap();
        let filter = PrefixListName::new("blue_hq").unwrap();
        let list = PrefixList::new(
            filter.clone(),
            [PrefixMatch::new("10.20.0.0/16".parse().unwrap(), 24).unwrap()],
        )
        .unwrap();
        let neighbor = BgpNeighbor::new(
            blue.clone(),
            peer,
            Asn::new(64512).unwrap(),
            filter.clone(),
            PrefixLimit::new(NonZeroU32::new(100).unwrap(), NonZeroU16::new(30).unwrap()),
        )
        .advertise(BgpAdvertisement::DefaultRoute)
        .as_override(true)
        .description("headquarters");
        let recorder = DesiredStateRecorder::new("pe-1");
        let program = vec![
            DeviceOperation::EnsurePrefixList(EnsurePrefixList::new(list)),
            DeviceOperation::EnsureBgpNeighbor(
                EnsureBgpNeighbor::new(neighbor.clone())
                    .password(BgpPassword::new("s3cret").unwrap()),
            ),
            DeviceOperation::GetBgpNeighbor(GetBgpNeighbor::new(blue.clone(), peer)),
        ];
        assert!(!format!("{program:?}").contains("s3cret"));
        assert!(!program[1].is_read() && program[2].is_read());
        let outputs = block_on(run(&recorder, program.clone())).unwrap();
        assert_eq!(
            outputs[2],
            DeviceOutput::BgpNeighbor(Some(BgpNeighborState {
                settings: Some(neighbor),
                password_protected: true,
                session: BgpSessionState::Idle,
                accepted_prefixes: None,
            }))
        );
        let again = block_on(run(&recorder, program)).unwrap();
        assert!(again.iter().all(|output| output.writes() == 0));
        let json = recorder.state().to_json();
        for expected in [
            "\"network\": \"10.20.0.0/16\"",
            "\"longest\": 24",
            "\"maximum_prefixes\": 100",
            "\"advertise\": \"default_route\"",
            "\"password_protected\": true",
        ] {
            assert!(json.contains(expected), "{expected}");
        }
        assert!(!json.contains("s3cret"));

        let removal = vec![
            DeviceOperation::RemoveBgpNeighbor(RemoveBgpNeighbor::new(blue.clone(), peer)),
            DeviceOperation::RemovePrefixList(RemovePrefixList::new(
                filter.clone(),
                AddressFamily::Ipv4,
            )),
            DeviceOperation::GetBgpNeighbor(GetBgpNeighbor::new(blue.clone(), peer)),
        ];
        let outputs = block_on(run(&recorder, removal)).unwrap();
        assert_eq!(outputs[2], DeviceOutput::BgpNeighbor(None));
        let state = recorder.into_state();
        assert_eq!(
            state.bgp_neighbors[&(blue, peer)],
            BgpNeighborRecord::Absent
        );
        assert_eq!(
            state.prefix_lists[&(AddressFamily::Ipv4, filter)],
            PrefixListState::Absent
        );
    }

    #[test]
    fn vrfs_their_routes_and_memberships_are_recorded() {
        use crate::{
            AddressFamily, EnsureVrf, GetVrf, NextHop, RemoveVrf, SetInterfaceVrf, Vrf,
            VrfMembership, VrfName,
        };
        let blue = VrfName::new("blue").unwrap();
        let vrf = Vrf::new(blue.clone(), [AddressFamily::Ipv4])
            .unwrap()
            .route_distinguisher("65000:1".parse().unwrap())
            .import_targets(["65000:1".parse().unwrap()])
            .export_targets(["65000:1".parse().unwrap()]);
        let route = StaticRoute::new("10.0.0.0/8".parse().unwrap(), NextHop::Discard)
            .unwrap()
            .in_vrf(blue.clone())
            .distance(std::num::NonZeroU8::new(250).unwrap());
        let recorder = DesiredStateRecorder::new("pe-1");
        let program = vec![
            DeviceOperation::EnsureVrf(EnsureVrf::new(vrf.clone())),
            DeviceOperation::EnsureStaticRoute(EnsureStaticRoute::new(route.clone())),
            DeviceOperation::SetInterfaceVrf(SetInterfaceVrf::new(
                port(),
                VrfMembership::Vrf(blue.clone()),
            )),
            DeviceOperation::RemoveVrf(RemoveVrf::new(VrfName::new("red").unwrap())),
            DeviceOperation::GetVrf(GetVrf::new(blue.clone())),
        ];
        let outputs = block_on(run(&recorder, program.clone())).unwrap();
        assert_eq!(outputs[4], crate::DeviceOutput::Vrf(Some(vrf.clone())));
        let again = block_on(run(&recorder, program)).unwrap();
        assert!(again.iter().all(|output| output.writes() == 0));

        let state = recorder.into_state();
        assert_eq!(state.vrfs[&blue], VrfState::Present(vrf));
        assert_eq!(
            state.static_routes[route.key()],
            StaticRouteState::Present(route.clone())
        );
        assert_eq!(
            state.interfaces[&port()].vrf,
            Some(VrfMembership::Vrf(blue))
        );
        let json = state.to_json();
        assert!(json.contains("\"route_distinguisher\": \"65000:1\""));
        assert!(json.contains("\"next_hop\": \"discard\""));
        assert!(json.contains("\"distance\": 250"));
        assert!(json.contains("\"routing_table\": {"));
    }

    #[test]
    fn a_primary_address_replaces_the_previous_primary() {
        use crate::{
            EnsureInterfaceAddress, GetInterfaceAddresses, InterfaceAddress, RemoveInterfaceAddress,
        };
        let address = |text: &str| text.parse::<InterfaceAddress>().unwrap();
        let recorder = DesiredStateRecorder::new("pe-1");
        let ensure = |text: &str| {
            DeviceOperation::EnsureInterfaceAddress(EnsureInterfaceAddress::new(
                port(),
                address(text),
            ))
        };
        let outputs = block_on(run(
            &recorder,
            vec![
                ensure("192.0.2.1/24"),
                ensure("198.51.100.1/24 secondary"),
                ensure("2001:db8::1/64"),
                ensure("203.0.113.1/24"),
                DeviceOperation::RemoveInterfaceAddress(RemoveInterfaceAddress::new(
                    port(),
                    "2001:db8::1".parse().unwrap(),
                )),
                DeviceOperation::GetInterfaceAddresses(GetInterfaceAddresses::new(port())),
            ],
        ))
        .unwrap();
        assert_eq!(
            outputs[5],
            crate::DeviceOutput::InterfaceAddresses(vec![
                address("198.51.100.1/24 secondary"),
                address("203.0.113.1/24"),
            ])
        );
        let again = block_on(run(&recorder, vec![ensure("203.0.113.1/24")])).unwrap();
        assert_eq!(again[0].writes(), 0);

        let state = recorder.into_state();
        let addresses = &state.interfaces[&port()].addresses;
        assert_eq!(
            addresses[&"192.0.2.1".parse::<IpAddr>().unwrap()],
            AddressState::Absent,
            "the replaced primary must be removed"
        );
        let json = state.to_json();
        assert!(json.contains("\"role\": \"secondary\""));
        assert!(json.contains("\"prefix_length\": 24"));
        let compact: String = json.split_whitespace().collect();
        assert!(compact.contains("\"address\":\"2001:db8::1\",\"ensure\":\"absent\""));
    }

    #[test]
    fn the_interface_layer_is_recorded_and_read_back() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        assert!(block_on(recorder.execute(GetInterfaceLayer::new(port()))).is_err());
        let routed = SetInterfaceLayer::new(port(), InterfaceLayer::Routed);
        assert_eq!(
            block_on(recorder.execute(routed.clone())).unwrap(),
            Change::Changed { writes: 1 }
        );
        assert_eq!(
            block_on(recorder.execute(routed)).unwrap(),
            Change::Unchanged
        );
        assert_eq!(
            block_on(recorder.execute(GetInterfaceLayer::new(port()))).unwrap(),
            InterfaceLayer::Routed
        );
        assert!(recorder.state().to_json().contains(r#""layer": "routed""#));
    }

    #[test]
    fn vlans_and_switch_ports_are_recorded_and_read_back() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        let id = VlanId::new(10).unwrap();
        let vlan = Vlan::new(id).named(crate::VlanName::new("customer-a").unwrap());
        block_on(recorder.execute(EnsureVlan::new(vlan.clone()))).unwrap();
        block_on(recorder.execute(RemoveVlan::new(VlanId::new(20).unwrap()))).unwrap();
        let trunk = SwitchPortMode::Trunk {
            native: VlanId::DEFAULT,
            allowed: "10-12,30".parse().unwrap(),
        };
        block_on(recorder.execute(SetSwitchPort::new(port(), trunk.clone()))).unwrap();
        assert_eq!(
            block_on(recorder.execute(GetVlan::new(id))).unwrap(),
            Some(vlan)
        );
        assert_eq!(
            block_on(recorder.execute(GetSwitchPort::new(port()))).unwrap(),
            trunk
        );
        let json: String = recorder
            .state()
            .to_json()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        assert!(json.contains(r#"{"id":10,"ensure":"present","name":"customer-a"}"#));
        assert!(json.contains(r#"{"id":20,"ensure":"absent"}"#));
        assert!(json.contains(
            r#""switch_port":{"mode":"trunk","native_vlan":1,"allowed_vlans":"10-12,30"}"#
        ));
    }

    #[test]
    fn an_exact_address_set_marks_every_other_address_absent() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        let address = |text: &str| text.parse::<InterfaceAddress>().unwrap();
        block_on(recorder.execute(EnsureInterfaceAddress::new(port(), address("192.0.2.1/24"))))
            .unwrap();
        let exact = crate::InterfaceAddressSet::new([address("203.0.113.1/24")]).unwrap();
        let change =
            block_on(recorder.execute(SetInterfaceAddresses::new(port(), exact.clone()))).unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        assert_eq!(
            block_on(recorder.execute(SetInterfaceAddresses::new(port(), exact))).unwrap(),
            Change::Unchanged
        );
        let state = recorder.state();
        let interface = &state.interfaces[&port()];
        assert!(interface.addresses_exact);
        assert_eq!(
            interface.addresses[&"192.0.2.1".parse::<IpAddr>().unwrap()],
            AddressState::Absent
        );
        assert_eq!(
            block_on(recorder.execute(GetInterfaceAddresses::new(port()))).unwrap(),
            vec![address("203.0.113.1/24")]
        );
        assert!(state.to_json().contains(r#""addresses_exact": true"#));
    }

    #[test]
    fn recording_converges_and_later_operations_win() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        block_on(run(&recorder, program())).unwrap();
        let again = block_on(run(&recorder, program())).unwrap();
        assert!(again.iter().all(|output| output.writes() == 0));

        block_on(run(
            &recorder,
            vec![
                DeviceOperation::DetachBandwidthPolicy(DetachBandwidthPolicy::new(
                    name("throttle"),
                    port(),
                    list_scope(),
                )),
                DeviceOperation::SetInterfaceBandwidthLimit(SetInterfaceBandwidthLimit::new(
                    port(),
                    limits(),
                )),
                DeviceOperation::RemoveInterfaceBandwidthLimit(RemoveInterfaceBandwidthLimit::new(
                    port(),
                )),
            ],
        ))
        .unwrap();
        let interface = &recorder.state().interfaces[&port()];
        assert_eq!(
            interface.attachments[&(name("throttle"), list_scope())],
            Presence::Absent
        );
        assert_eq!(
            interface.attachments[&(name("throttle"), PolicyScope::Interface)],
            Presence::Present
        );
        assert_eq!(interface.bandwidth_limit, Some(LimitState::Absent));
    }

    #[test]
    fn reads_answer_from_the_recorded_state() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        block_on(run(&recorder, program())).unwrap();
        let outputs = block_on(run(
            &recorder,
            vec![
                DeviceOperation::GetBandwidthPolicy(GetBandwidthPolicy::new(name("throttle"))),
                DeviceOperation::GetBandwidthPolicy(GetBandwidthPolicy::new(name("old"))),
                DeviceOperation::GetInterfacePolicies(GetInterfacePolicies::new(port())),
            ],
        ))
        .unwrap();
        assert_eq!(outputs[0], DeviceOutput::BandwidthPolicy(Some(throttle())));
        assert_eq!(outputs[1], DeviceOutput::BandwidthPolicy(None));
        let DeviceOutput::InterfacePolicies(observed) = &outputs[2] else {
            panic!("expected interface policies");
        };
        assert_eq!(observed.attachments.len(), 2);
        assert!(observed.bandwidth_limit.is_none());

        let error = block_on(run(
            &recorder,
            vec![DeviceOperation::GetInterfaceState(GetInterfaceState::new(
                port(),
            ))],
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
    }

    #[test]
    fn the_rendered_document_is_deterministic_neutral_json() {
        let recorder = DesiredStateRecorder::new("leaf-1");
        block_on(run(&recorder, program())).unwrap();
        block_on(run(
            &recorder,
            vec![DeviceOperation::SetInterfaceBandwidthLimit(
                SetInterfaceBandwidthLimit::new(
                    InterfaceName::new("Ethernet1/2").unwrap(),
                    limits(),
                ),
            )],
        ))
        .unwrap();
        let expected = r#"{
  "schema": "network-device.desired-state/8",
  "device": "leaf-1",
  "policies": [
    {
      "name": "old",
      "ensure": "absent"
    },
    {
      "name": "throttle",
      "ensure": "present",
      "ingress": {
        "rate_bps": 10000000,
        "burst_bytes": null
      },
      "egress": {
        "rate_bps": 20000000,
        "burst_bytes": 1500000
      }
    }
  ],
  "access_lists": [
    {
      "name": "list-1",
      "ensure": "present",
      "entries": [
        {
          "source": "192.0.2.20/32",
          "destination": null
        },
        {
          "source": null,
          "destination": "192.0.2.20/32"
        }
      ]
    }
  ],
  "vrfs": [],
  "vrf_overlays": [],
  "bgp_vrfs": [],
  "prefix_lists": [],
  "bgp_neighbors": [],
  "vlans": [],
  "interfaces": [
    {
      "name": "Ethernet1/1",
      "administrative_state": null,
      "description": "uplink \"A\"\tport",
      "layer": null,
      "switch_port": null,
      "attachments": [
        {
          "policy": "throttle",
          "access_list": null,
          "ensure": "present"
        },
        {
          "policy": "throttle",
          "access_list": "list-1",
          "ensure": "present"
        }
      ],
      "bandwidth_limit": null,
      "routing_table": null,
      "addresses": [],
      "addresses_exact": false
    },
    {
      "name": "Ethernet1/2",
      "administrative_state": null,
      "description": null,
      "layer": null,
      "switch_port": null,
      "attachments": [],
      "bandwidth_limit": {
        "ensure": "present",
        "ingress": {
          "rate_bps": 10000000,
          "burst_bytes": null
        },
        "egress": {
          "rate_bps": 20000000,
          "burst_bytes": 1500000
        }
      },
      "routing_table": null,
      "addresses": [],
      "addresses_exact": false
    }
  ],
  "static_routes": [
    {
      "vrf": null,
      "destination": "198.51.100.0/24",
      "next_hop": "192.0.2.1",
      "ensure": "absent"
    }
  ]
}
"#;
        assert_eq!(recorder.into_state().to_json(), expected);
    }
}
