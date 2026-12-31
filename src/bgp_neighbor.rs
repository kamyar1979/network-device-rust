//! Vendor-neutral values for BGP neighbours of a VRF: the prefix lists that
//! filter what they announce, their settings and the state of their session.

use crate::{AddressFamily, Asn, IpPrefix, VrfName};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::num::{NonZeroU16, NonZeroU32};
use std::str::FromStr;

/// Longest accepted [`PrefixListName`].
pub const MAX_PREFIX_LIST_NAME_LENGTH: usize = 63;
/// Longest accepted [`BgpPassword`] (RFC 2385).
pub const MAX_BGP_PASSWORD_LENGTH: usize = 80;

/// A validated, vendor-neutral prefix-list name.
///
/// Names are 1 to 63 ASCII letters, digits, hyphens or underscores. A driver
/// whose device accepts shorter names rejects the operation.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PrefixListName(String);

impl PrefixListName {
    /// Creates a name, rejecting empty, overlong, or non-ASCII-word values.
    pub fn new(value: impl Into<String>) -> Result<Self, PrefixListNameError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_PREFIX_LIST_NAME_LENGTH {
            return Err(PrefixListNameError::Length);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(PrefixListNameError::Character);
        }
        Ok(Self(value))
    }

    /// Returns the name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PrefixListName {
    type Err = PrefixListNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<&str> for PrefixListName {
    type Error = PrefixListNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for PrefixListName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Validation errors for [`PrefixListName`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixListNameError {
    /// The name is empty or longer than [`MAX_PREFIX_LIST_NAME_LENGTH`].
    Length,
    /// The name contains a character other than ASCII letters, digits, `-` or `_`.
    Character,
}

impl fmt::Display for PrefixListNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => write!(
                formatter,
                "a prefix-list name has 1 to {MAX_PREFIX_LIST_NAME_LENGTH} characters"
            ),
            Self::Character => formatter
                .write_str("a prefix-list name has only ASCII letters, digits, '-' and '_'"),
        }
    }
}

impl std::error::Error for PrefixListNameError {}

/// Matches every route inside a network, from the network's own prefix length
/// up to a longest one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PrefixMatch {
    network: IpPrefix,
    longest: u8,
}

impl PrefixMatch {
    /// Matches `network` and its subnets up to the prefix length `longest`.
    pub fn new(network: IpPrefix, longest: u8) -> Result<Self, PrefixMatchError> {
        if !is_network(network) {
            return Err(PrefixMatchError::HostBits);
        }
        let maximum = match network.address() {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if longest < network.prefix_length() || longest > maximum {
            return Err(PrefixMatchError::Longest);
        }
        Ok(Self { network, longest })
    }

    /// Matches `network` alone.
    pub fn exact(network: IpPrefix) -> Result<Self, PrefixMatchError> {
        Self::new(network, network.prefix_length())
    }

    /// Returns the network.
    pub const fn network(self) -> IpPrefix {
        self.network
    }

    /// Returns the longest prefix length matched.
    pub const fn longest(self) -> u8 {
        self.longest
    }
}

fn is_network(prefix: IpPrefix) -> bool {
    let length = u32::from(prefix.prefix_length());
    match prefix.address() {
        IpAddr::V4(address) => {
            u32::from(address) & u32::MAX.checked_shr(length).unwrap_or_default() == 0
        }
        IpAddr::V6(address) => {
            u128::from(address) & u128::MAX.checked_shr(length).unwrap_or_default() == 0
        }
    }
}

/// Validation errors for [`PrefixMatch`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixMatchError {
    /// The network has bits set beyond its prefix length.
    HostBits,
    /// The longest prefix length is shorter than the network's own, or longer
    /// than an address.
    Longest,
}

impl fmt::Display for PrefixMatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::HostBits => "the network has bits set beyond its prefix length",
            Self::Longest => {
                "the longest prefix length must be from the network's own to the address length"
            }
        })
    }
}

impl std::error::Error for PrefixMatchError {}

/// A named list of the routes a filter accepts; every other route is dropped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrefixList {
    name: PrefixListName,
    family: AddressFamily,
    entries: BTreeSet<PrefixMatch>,
}

impl PrefixList {
    /// Creates a list with at least one entry, all of one address family and
    /// each network once.
    pub fn new(
        name: PrefixListName,
        entries: impl IntoIterator<Item = PrefixMatch>,
    ) -> Result<Self, PrefixListError> {
        let mut unique = BTreeSet::new();
        let mut networks = BTreeSet::new();
        for entry in entries {
            if !networks.insert(entry.network()) {
                return Err(PrefixListError::RepeatedNetwork);
            }
            unique.insert(entry);
        }
        let family = unique
            .first()
            .map(|entry: &PrefixMatch| AddressFamily::of(entry.network().address()))
            .ok_or(PrefixListError::Empty)?;
        if unique
            .iter()
            .any(|entry| AddressFamily::of(entry.network().address()) != family)
        {
            return Err(PrefixListError::MixedFamilies);
        }
        Ok(Self {
            name,
            family,
            entries: unique,
        })
    }

    /// Returns the name.
    pub const fn name(&self) -> &PrefixListName {
        &self.name
    }

    /// Returns the address family of every entry.
    pub const fn family(&self) -> AddressFamily {
        self.family
    }

    /// Returns the entries, in order.
    pub const fn entries(&self) -> &BTreeSet<PrefixMatch> {
        &self.entries
    }
}

/// Validation errors for [`PrefixList`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixListError {
    /// The list has no entry.
    Empty,
    /// The entries are of more than one address family.
    MixedFamilies,
    /// Two entries match the same network.
    RepeatedNetwork,
}

impl fmt::Display for PrefixListError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "a prefix list has at least one entry",
            Self::MixedFamilies => "a prefix list holds one address family",
            Self::RepeatedNetwork => "a prefix list holds each network once",
        })
    }
}

impl std::error::Error for PrefixListError {}

/// How many routes of a neighbour a device accepts. Above the maximum it closes
/// the session, and opens it again after the restart time.
///
/// Every route that passes the filter counts. Whether one the filter drops
/// counts too is up to the device: it never enters a routing table.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PrefixLimit {
    /// Most routes accepted.
    pub maximum: NonZeroU32,
    /// Minutes the session stays closed after exceeding the maximum.
    pub restart_after_minutes: NonZeroU16,
}

impl PrefixLimit {
    /// Creates a limit.
    pub const fn new(maximum: NonZeroU32, restart_after_minutes: NonZeroU16) -> Self {
        Self {
            maximum,
            restart_after_minutes,
        }
    }
}

/// What the device announces to a neighbour.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BgpAdvertisement {
    /// The VRF's routes.
    #[default]
    VrfRoutes,
    /// Only a default route, whether or not the VRF has one.
    DefaultRoute,
}

impl BgpAdvertisement {
    /// Stable lowercase name: `vrf_routes` or `default_route`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VrfRoutes => "vrf_routes",
            Self::DefaultRoute => "default_route",
        }
    }
}

/// The settings of an external BGP neighbour of a VRF. The peer's address
/// family is the family of the routes exchanged.
///
/// A password is no part of the settings: it is only ever written, with
/// [`EnsureBgpNeighbor`](crate::EnsureBgpNeighbor).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BgpNeighbor {
    vrf: VrfName,
    peer: IpAddr,
    peer_asn: Asn,
    accept: PrefixListName,
    limit: PrefixLimit,
    advertisement: BgpAdvertisement,
    as_override: bool,
    description: Option<String>,
}

impl BgpNeighbor {
    /// Creates a neighbour that may announce only what `accept` lists, up to
    /// `limit`, and receives the VRF's routes.
    pub const fn new(
        vrf: VrfName,
        peer: IpAddr,
        peer_asn: Asn,
        accept: PrefixListName,
        limit: PrefixLimit,
    ) -> Self {
        Self {
            vrf,
            peer,
            peer_asn,
            accept,
            limit,
            advertisement: BgpAdvertisement::VrfRoutes,
            as_override: false,
            description: None,
        }
    }

    /// Sets what the device announces to the neighbour.
    pub const fn advertise(mut self, advertisement: BgpAdvertisement) -> Self {
        self.advertisement = advertisement;
        self
    }

    /// Sets whether the neighbour's own AS number is replaced by the device's
    /// in the routes sent, so sites sharing one AS number accept each other's.
    pub const fn as_override(mut self, as_override: bool) -> Self {
        self.as_override = as_override;
        self
    }

    /// Sets the description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Returns the VRF.
    pub const fn vrf(&self) -> &VrfName {
        &self.vrf
    }

    /// Returns the neighbour's address.
    pub const fn peer(&self) -> IpAddr {
        self.peer
    }

    /// Returns the family of the routes exchanged.
    pub const fn family(&self) -> AddressFamily {
        AddressFamily::of(self.peer)
    }

    /// Returns the neighbour's AS number.
    pub const fn peer_asn(&self) -> Asn {
        self.peer_asn
    }

    /// Returns the prefix list of the routes accepted.
    pub const fn accept(&self) -> &PrefixListName {
        &self.accept
    }

    /// Returns the limit on received routes.
    pub const fn limit(&self) -> PrefixLimit {
        self.limit
    }

    /// Returns what the device announces to the neighbour.
    pub const fn advertisement(&self) -> BgpAdvertisement {
        self.advertisement
    }

    /// Whether the neighbour's own AS number is replaced in routes sent.
    pub const fn overrides_as(&self) -> bool {
        self.as_override
    }

    /// Returns the description, if any.
    pub fn description_text(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

/// The password that authenticates a BGP session (RFC 2385). It is never
/// shown: neither its `Debug` form nor its errors contain it.
#[derive(Clone, Eq, PartialEq)]
pub struct BgpPassword(String);

impl BgpPassword {
    /// Creates a password of 1 to 80 printable ASCII characters without
    /// spaces. A driver whose device accepts fewer rejects the operation.
    pub fn new(value: impl Into<String>) -> Result<Self, BgpPasswordError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_BGP_PASSWORD_LENGTH {
            return Err(BgpPasswordError::Length);
        }
        if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(BgpPasswordError::Character);
        }
        Ok(Self(value))
    }

    /// Returns the password, for a driver to send to its device.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BgpPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BgpPassword(<hidden>)")
    }
}

/// Validation errors for [`BgpPassword`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BgpPasswordError {
    /// The password is empty or longer than [`MAX_BGP_PASSWORD_LENGTH`].
    Length,
    /// The password contains a space or a character outside printable ASCII.
    Character,
}

impl fmt::Display for BgpPasswordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => write!(
                formatter,
                "a BGP password has 1 to {MAX_BGP_PASSWORD_LENGTH} characters"
            ),
            Self::Character => {
                formatter.write_str("a BGP password has only printable ASCII without spaces")
            }
        }
    }
}

impl std::error::Error for BgpPasswordError {}

/// State of a BGP session: those of RFC 4271, and being closed by the limit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BgpSessionState {
    /// Not trying to connect.
    Idle,
    /// Waiting for a connection it opened.
    Connect,
    /// Still trying to connect.
    Active,
    /// Waiting for the neighbour's open message.
    OpenSent,
    /// Waiting for the neighbour to confirm.
    OpenConfirm,
    /// Exchanging routes.
    Established,
    /// Closed because the neighbour exceeded its [`PrefixLimit`]; it opens again
    /// after the restart time.
    LimitExceeded,
}

impl BgpSessionState {
    /// Stable lowercase name, such as `established` or `open_sent`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connect => "connect",
            Self::Active => "active",
            Self::OpenSent => "open_sent",
            Self::OpenConfirm => "open_confirm",
            Self::Established => "established",
            Self::LimitExceeded => "limit_exceeded",
        }
    }
}

/// What a device reports about a BGP neighbour.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BgpNeighborState {
    /// The neighbour's settings; `None` when the device holds some that
    /// [`BgpNeighbor`] cannot express, such as a neighbour without a filter.
    pub settings: Option<BgpNeighbor>,
    /// Whether the session uses a password.
    pub password_protected: bool,
    /// State of the session.
    pub session: BgpSessionState,
    /// Routes accepted by the filter; `None` while the session is not
    /// established or when the device does not tell.
    pub accepted_prefixes: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(text: &str) -> IpPrefix {
        text.parse().unwrap()
    }

    fn entry(text: &str, longest: u8) -> PrefixMatch {
        PrefixMatch::new(network(text), longest).unwrap()
    }

    fn name() -> PrefixListName {
        PrefixListName::new("blue_hq").unwrap()
    }

    #[test]
    fn a_match_covers_a_network_up_to_a_longest_length() {
        assert_eq!(entry("10.20.0.0/16", 24).longest(), 24);
        assert_eq!(
            PrefixMatch::exact(network("0.0.0.0/0")).unwrap().longest(),
            0
        );
        assert!(PrefixMatch::exact(network("::/0")).is_ok());
        assert!(PrefixMatch::exact(network("2001:db8::1/128")).is_ok());
        assert_eq!(
            PrefixMatch::new(network("10.20.0.1/16"), 24),
            Err(PrefixMatchError::HostBits)
        );
        assert_eq!(
            PrefixMatch::new(network("2001:db8::1/64"), 64),
            Err(PrefixMatchError::HostBits)
        );
        for longest in [15, 33] {
            assert_eq!(
                PrefixMatch::new(network("10.20.0.0/16"), longest),
                Err(PrefixMatchError::Longest)
            );
        }
    }

    #[test]
    fn a_list_holds_one_family_and_each_network_once() {
        let list = PrefixList::new(
            name(),
            [entry("10.30.0.0/16", 16), entry("10.20.0.0/16", 24)],
        )
        .unwrap();
        assert_eq!(list.family(), AddressFamily::Ipv4);
        assert_eq!(
            list.entries().first().unwrap().network(),
            network("10.20.0.0/16")
        );
        assert_eq!(PrefixList::new(name(), []), Err(PrefixListError::Empty));
        assert_eq!(
            PrefixList::new(
                name(),
                [entry("10.20.0.0/16", 24), entry("2001:db8::/32", 48)]
            ),
            Err(PrefixListError::MixedFamilies)
        );
        assert_eq!(
            PrefixList::new(
                name(),
                [entry("10.20.0.0/16", 24), entry("10.20.0.0/16", 20)]
            ),
            Err(PrefixListError::RepeatedNetwork)
        );
    }

    #[test]
    fn a_list_name_is_a_short_word() {
        assert!(PrefixListName::new("a".repeat(63)).is_ok());
        assert_eq!(
            PrefixListName::new("a".repeat(64)),
            Err(PrefixListNameError::Length)
        );
        assert_eq!(
            "a b".parse::<PrefixListName>(),
            Err(PrefixListNameError::Character)
        );
    }

    #[test]
    fn a_password_is_never_shown() {
        let password = BgpPassword::new("s3cret!").unwrap();
        assert_eq!(password.expose(), "s3cret!");
        assert_eq!(format!("{password:?}"), "BgpPassword(<hidden>)");
        assert_eq!(BgpPassword::new(""), Err(BgpPasswordError::Length));
        assert_eq!(
            BgpPassword::new("x".repeat(81)),
            Err(BgpPasswordError::Length)
        );
        let error = BgpPassword::new("two words").unwrap_err();
        assert_eq!(error, BgpPasswordError::Character);
        assert!(!error.to_string().contains("two words"));
    }

    #[test]
    fn a_neighbour_exchanges_routes_of_its_address_family() {
        let neighbor = BgpNeighbor::new(
            VrfName::new("blue").unwrap(),
            "2001:db8::2".parse().unwrap(),
            Asn::new(64512).unwrap(),
            name(),
            PrefixLimit::new(NonZeroU32::new(50).unwrap(), NonZeroU16::new(30).unwrap()),
        );
        assert_eq!(neighbor.family(), AddressFamily::Ipv6);
        assert_eq!(neighbor.advertisement(), BgpAdvertisement::VrfRoutes);
        assert!(!neighbor.overrides_as());
        assert_eq!(neighbor.description_text(), None);
    }
}
