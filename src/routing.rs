//! Vendor-neutral routing values: VRFs and static routes.

use crate::IpPrefix;
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU8;
use std::str::FromStr;

/// Longest VRF name accepted, so a name fits every driver (NX-OS allows 32).
pub const MAX_VRF_NAME_LENGTH: usize = 32;

/// A validated VRF name: 1 to [`MAX_VRF_NAME_LENGTH`] ASCII letters, digits,
/// `-`, `_` or `.`, starting with a letter or digit.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VrfName(String);

impl VrfName {
    /// Validates `name`.
    pub fn new(name: impl Into<String>) -> Result<Self, VrfNameError> {
        let name = name.into();
        let valid_start = name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
        let valid_bytes = name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if valid_start && valid_bytes && name.len() <= MAX_VRF_NAME_LENGTH {
            Ok(Self(name))
        } else {
            Err(VrfNameError { name })
        }
    }

    /// Returns the name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for VrfName {
    type Err = VrfNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<&str> for VrfName {
    type Error = VrfNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for VrfName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Error returned for an invalid [`VrfName`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VrfNameError {
    name: String,
}

impl fmt::Display for VrfNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "'{}' is not a VRF name: 1 to {MAX_VRF_NAME_LENGTH} ASCII letters, digits, '-', '_' or '.', starting with a letter or digit",
            self.name
        )
    }
}

impl std::error::Error for VrfNameError {}

/// A route distinguisher or route target in one of the RFC 4364 forms.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ExtendedCommunity {
    /// Type 0: `<2-byte asn>:<32-bit number>`.
    TwoByteAsn {
        /// Administrator AS number.
        asn: u16,
        /// Assigned number.
        number: u32,
    },
    /// Type 1: `<ipv4>:<16-bit number>`.
    Ipv4 {
        /// Administrator address.
        address: Ipv4Addr,
        /// Assigned number.
        number: u16,
    },
    /// Type 2: `<4-byte asn>:<16-bit number>`, for an AS number above 65535.
    FourByteAsn {
        /// Administrator AS number, above 65535.
        asn: u32,
        /// Assigned number.
        number: u16,
    },
}

impl FromStr for ExtendedCommunity {
    type Err = ExtendedCommunityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || ExtendedCommunityError {
            value: value.to_owned(),
        };
        let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        let (administrator, number) = value.split_once(':').ok_or_else(invalid)?;
        if !digits(number) {
            return Err(invalid());
        }
        if let Ok(address) = administrator.parse::<Ipv4Addr>() {
            let number = number.parse().map_err(|_| invalid())?;
            return Ok(Self::Ipv4 { address, number });
        }
        if !digits(administrator) {
            return Err(invalid());
        }
        let asn: u32 = administrator.parse().map_err(|_| invalid())?;
        match u16::try_from(asn) {
            Ok(asn) => Ok(Self::TwoByteAsn {
                asn,
                number: number.parse().map_err(|_| invalid())?,
            }),
            Err(_) => Ok(Self::FourByteAsn {
                asn,
                number: number.parse().map_err(|_| invalid())?,
            }),
        }
    }
}

impl fmt::Display for ExtendedCommunity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TwoByteAsn { asn, number } => write!(formatter, "{asn}:{number}"),
            Self::Ipv4 { address, number } => write!(formatter, "{address}:{number}"),
            Self::FourByteAsn { asn, number } => write!(formatter, "{asn}:{number}"),
        }
    }
}

/// Error returned for text that is not an RFC 4364 value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtendedCommunityError {
    value: String,
}

impl fmt::Display for ExtendedCommunityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "'{}' is not <2-byte asn>:<32-bit number>, <ipv4>:<16-bit number> or <4-byte asn>:<16-bit number>",
            self.value
        )
    }
}

impl std::error::Error for ExtendedCommunityError {}

/// An IP address family.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AddressFamily {
    /// IPv4 unicast.
    Ipv4,
    /// IPv6 unicast.
    Ipv6,
}

impl AddressFamily {
    /// The family of an address.
    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }

    /// Stable lowercase name: `ipv4` or `ipv6`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A VRF: a routing table with its route distinguisher, the route targets it
/// imports and exports, and the address families it routes. The same route
/// targets apply to every enabled family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Vrf {
    name: VrfName,
    route_distinguisher: Option<ExtendedCommunity>,
    import_targets: BTreeSet<ExtendedCommunity>,
    export_targets: BTreeSet<ExtendedCommunity>,
    address_families: BTreeSet<AddressFamily>,
}

impl Vrf {
    /// Creates a VRF routing at least one address family, without a route
    /// distinguisher or route targets.
    pub fn new(
        name: VrfName,
        address_families: impl IntoIterator<Item = AddressFamily>,
    ) -> Result<Self, VrfError> {
        let address_families: BTreeSet<_> = address_families.into_iter().collect();
        if address_families.is_empty() {
            return Err(VrfError::NoAddressFamily);
        }
        Ok(Self {
            name,
            route_distinguisher: None,
            import_targets: BTreeSet::new(),
            export_targets: BTreeSet::new(),
            address_families,
        })
    }

    /// Sets the route distinguisher.
    pub fn route_distinguisher(mut self, distinguisher: ExtendedCommunity) -> Self {
        self.route_distinguisher = Some(distinguisher);
        self
    }

    /// Adds route targets to import.
    pub fn import_targets(mut self, targets: impl IntoIterator<Item = ExtendedCommunity>) -> Self {
        self.import_targets.extend(targets);
        self
    }

    /// Adds route targets to export.
    pub fn export_targets(mut self, targets: impl IntoIterator<Item = ExtendedCommunity>) -> Self {
        self.export_targets.extend(targets);
        self
    }

    /// Returns the name.
    pub fn name(&self) -> &VrfName {
        &self.name
    }

    /// Returns the route distinguisher, if any.
    pub fn distinguisher(&self) -> Option<ExtendedCommunity> {
        self.route_distinguisher
    }

    /// Returns the imported route targets, in order.
    pub fn imports(&self) -> &BTreeSet<ExtendedCommunity> {
        &self.import_targets
    }

    /// Returns the exported route targets, in order.
    pub fn exports(&self) -> &BTreeSet<ExtendedCommunity> {
        &self.export_targets
    }

    /// Returns the routed address families, in order.
    pub fn address_families(&self) -> &BTreeSet<AddressFamily> {
        &self.address_families
    }
}

/// Validation error for [`Vrf`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VrfError {
    /// A VRF routes at least one address family.
    NoAddressFamily,
}

impl fmt::Display for VrfError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a VRF routes at least one address family")
    }
}

impl std::error::Error for VrfError {}

/// The routing table an interface forwards in.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum VrfMembership {
    /// The device's global (default) routing table.
    Global,
    /// A named VRF.
    Vrf(VrfName),
}

/// Where a static route sends matching traffic.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum NextHop {
    /// Forward to a gateway address of the destination's family.
    Address(IpAddr),
    /// Drop the traffic (a null route).
    Discard,
}

impl fmt::Display for NextHop {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(formatter),
            Self::Discard => formatter.write_str("discard"),
        }
    }
}

/// What identifies a static route on a device: its table, destination and
/// next hop. Several next hops for one destination are separate routes.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StaticRouteKey {
    vrf: Option<VrfName>,
    destination: IpPrefix,
    next_hop: NextHop,
}

impl StaticRouteKey {
    /// Creates a key in the global table, requiring an address next hop to
    /// use the destination's family.
    pub fn new(destination: IpPrefix, next_hop: NextHop) -> Result<Self, StaticRouteError> {
        if let NextHop::Address(address) = next_hop
            && AddressFamily::of(address) != AddressFamily::of(destination.address())
        {
            return Err(StaticRouteError::AddressFamilyMismatch);
        }
        Ok(Self {
            vrf: None,
            destination,
            next_hop,
        })
    }

    /// Places the route in a VRF instead of the global table.
    pub fn in_vrf(mut self, vrf: VrfName) -> Self {
        self.vrf = Some(vrf);
        self
    }

    /// Returns the VRF, or `None` for the global table.
    pub fn vrf(&self) -> Option<&VrfName> {
        self.vrf.as_ref()
    }

    /// Returns the destination.
    pub const fn destination(&self) -> IpPrefix {
        self.destination
    }

    /// Returns the next hop.
    pub const fn next_hop(&self) -> NextHop {
        self.next_hop
    }

    /// Returns the destination's address family.
    pub const fn family(&self) -> AddressFamily {
        AddressFamily::of(self.destination.address())
    }
}

/// Default administrative distance of a static route.
pub const DEFAULT_STATIC_DISTANCE: NonZeroU8 = NonZeroU8::MIN;

/// A static route: its identity plus administrative distance and tag.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StaticRoute {
    key: StaticRouteKey,
    distance: NonZeroU8,
    tag: Option<u32>,
}

impl StaticRoute {
    /// Creates a global-table route with the default distance and no tag,
    /// requiring an address next hop to use the destination's family.
    pub fn new(destination: IpPrefix, next_hop: NextHop) -> Result<Self, StaticRouteError> {
        Ok(Self::from_key(StaticRouteKey::new(destination, next_hop)?))
    }

    /// Creates a route with the default distance and no tag.
    pub const fn from_key(key: StaticRouteKey) -> Self {
        Self {
            key,
            distance: DEFAULT_STATIC_DISTANCE,
            tag: None,
        }
    }

    /// Places the route in a VRF instead of the global table.
    pub fn in_vrf(mut self, vrf: VrfName) -> Self {
        self.key = self.key.in_vrf(vrf);
        self
    }

    /// Sets the administrative distance.
    pub const fn distance(mut self, distance: NonZeroU8) -> Self {
        self.distance = distance;
        self
    }

    /// Sets the route tag.
    pub const fn tag(mut self, tag: u32) -> Self {
        self.tag = Some(tag);
        self
    }

    /// Returns the route's identity.
    pub const fn key(&self) -> &StaticRouteKey {
        &self.key
    }

    /// Returns the VRF, or `None` for the global table.
    pub fn vrf(&self) -> Option<&VrfName> {
        self.key.vrf()
    }

    /// Returns the destination.
    pub const fn destination(&self) -> IpPrefix {
        self.key.destination
    }

    /// Returns the next hop.
    pub const fn next_hop(&self) -> NextHop {
        self.key.next_hop
    }

    /// Returns the administrative distance.
    pub const fn administrative_distance(&self) -> NonZeroU8 {
        self.distance
    }

    /// Returns the route tag, if any.
    pub const fn route_tag(&self) -> Option<u32> {
        self.tag
    }
}

/// Validation error for [`StaticRoute`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaticRouteError {
    /// The destination and next hop use different IP address families.
    AddressFamilyMismatch,
}

impl fmt::Display for StaticRouteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .write_str("static-route destination and next hop must use the same address family")
    }
}

impl std::error::Error for StaticRouteError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn route_rejects_a_next_hop_from_another_address_family() {
        let destination = "192.0.2.0/24".parse::<IpPrefix>().unwrap();
        assert_eq!(
            StaticRoute::new(
                destination,
                NextHop::Address(IpAddr::V6(Ipv6Addr::LOCALHOST))
            ),
            Err(StaticRouteError::AddressFamilyMismatch)
        );
        assert!(
            StaticRoute::new(
                destination,
                NextHop::Address(IpAddr::V4(Ipv4Addr::LOCALHOST))
            )
            .is_ok()
        );
        assert!(StaticRoute::new(destination, NextHop::Discard).is_ok());
    }

    #[test]
    fn a_route_is_identified_by_table_destination_and_next_hop() {
        let destination = "192.0.2.0/24".parse::<IpPrefix>().unwrap();
        let route = StaticRoute::new(destination, NextHop::Discard)
            .unwrap()
            .in_vrf(VrfName::new("blue").unwrap())
            .distance(NonZeroU8::new(200).unwrap())
            .tag(7);
        assert_eq!(route.vrf().map(VrfName::as_str), Some("blue"));
        assert_eq!(route.administrative_distance().get(), 200);
        assert_eq!(
            route.key(),
            &StaticRouteKey::new(destination, NextHop::Discard)
                .unwrap()
                .in_vrf(VrfName::new("blue").unwrap())
        );
        assert_eq!(route.key().family(), AddressFamily::Ipv4);
    }

    #[test]
    fn vrf_names_fit_every_driver() {
        assert!(VrfName::new("customer-a").is_ok());
        assert!(VrfName::new("Cust_A.1").is_ok());
        assert!(VrfName::new("a".repeat(MAX_VRF_NAME_LENGTH)).is_ok());
        for bad in ["", "-a", "a b", "a/b", &"a".repeat(MAX_VRF_NAME_LENGTH + 1)] {
            assert!(VrfName::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn extended_communities_read_the_three_rfc_4364_forms() {
        let parse = |text: &str| text.parse::<ExtendedCommunity>();
        assert_eq!(
            parse("65000:4294967295"),
            Ok(ExtendedCommunity::TwoByteAsn {
                asn: 65000,
                number: u32::MAX
            })
        );
        assert_eq!(
            parse("192.0.2.1:7"),
            Ok(ExtendedCommunity::Ipv4 {
                address: Ipv4Addr::new(192, 0, 2, 1),
                number: 7
            })
        );
        assert_eq!(
            parse("4200000000:7"),
            Ok(ExtendedCommunity::FourByteAsn {
                asn: 4_200_000_000,
                number: 7
            })
        );
        for bad in [
            "",
            "65000",
            ":1",
            "65000:",
            "a:1",
            "65000:+1",
            "1:2:3",
            "192.0.2.1:65536",
            "4200000000:65536",
            "4294967296:1",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        for text in ["65000:100", "192.0.2.1:7", "4200000000:7"] {
            assert_eq!(parse(text).unwrap().to_string(), text);
        }
    }

    #[test]
    fn a_vrf_routes_at_least_one_family_and_keeps_targets_once() {
        let name = VrfName::new("blue").unwrap();
        assert_eq!(Vrf::new(name.clone(), []), Err(VrfError::NoAddressFamily));
        let target: ExtendedCommunity = "65000:1".parse().unwrap();
        let vrf = Vrf::new(name, [AddressFamily::Ipv6, AddressFamily::Ipv4])
            .unwrap()
            .import_targets([target, target])
            .export_targets([target]);
        assert_eq!(vrf.imports().len(), 1);
        assert_eq!(
            vrf.address_families().iter().copied().collect::<Vec<_>>(),
            [AddressFamily::Ipv4, AddressFamily::Ipv6]
        );
    }
}
