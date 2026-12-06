//! Neutral interface and IP-prefix value types.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// A validated, vendor-neutral interface identifier.
///
/// The value is preserved as supplied because interface naming conventions
/// vary across vendors and platforms.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InterfaceName(String);

impl InterfaceName {
    /// Creates an interface name, rejecting empty and control-character values.
    pub fn new(value: impl Into<String>) -> Result<Self, InterfaceNameError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(InterfaceNameError::Empty);
        }
        if value.chars().any(char::is_control) {
            return Err(InterfaceNameError::ControlCharacter);
        }
        Ok(Self(value))
    }

    /// Returns the original interface identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for InterfaceName {
    type Err = InterfaceNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<&str> for InterfaceName {
    type Error = InterfaceNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validation errors for [`InterfaceName`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceNameError {
    /// The name is empty or contains only whitespace.
    Empty,
    /// The name contains a control character.
    ControlCharacter,
}

impl fmt::Display for InterfaceNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "interface name must not be empty or whitespace-only",
            Self::ControlCharacter => "interface name must not contain control characters",
        })
    }
}

impl std::error::Error for InterfaceNameError {}

/// A validated IP address and network prefix length.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IpPrefix {
    /// Address portion of the prefix.
    address: IpAddr,
    /// Prefix length, from zero through 32 or 128 according to address family.
    prefix_length: u8,
}

impl IpPrefix {
    /// Creates a prefix after validating its length against the address family.
    pub fn new(address: IpAddr, prefix_length: u8) -> Result<Self, IpPrefixError> {
        let maximum = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_length > maximum {
            return Err(IpPrefixError {
                prefix_length,
                maximum,
            });
        }
        Ok(Self {
            address,
            prefix_length,
        })
    }

    /// Returns the address portion of this prefix.
    pub const fn address(self) -> IpAddr {
        self.address
    }

    /// Returns the prefix length.
    pub const fn prefix_length(self) -> u8 {
        self.prefix_length
    }
}

impl FromStr for IpPrefix {
    type Err = IpPrefixParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, length) = value
            .rsplit_once('/')
            .ok_or(IpPrefixParseError::MissingPrefixLength)?;
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| IpPrefixParseError::InvalidAddress)?;
        let length = length
            .parse::<u8>()
            .map_err(|_| IpPrefixParseError::InvalidPrefixLength)?;
        Self::new(address, length).map_err(IpPrefixParseError::OutOfRange)
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix_length)
    }
}

/// Error returned when an IP prefix length exceeds its address family's limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpPrefixError {
    /// Supplied prefix length.
    pub prefix_length: u8,
    /// Maximum permitted prefix length.
    pub maximum: u8,
}

impl fmt::Display for IpPrefixError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "prefix length {} exceeds maximum {}",
            self.prefix_length, self.maximum
        )
    }
}

impl std::error::Error for IpPrefixError {}

/// Parsing errors for [`IpPrefix`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpPrefixParseError {
    /// The input did not contain a slash and prefix length.
    MissingPrefixLength,
    /// The address portion is not a valid IPv4 or IPv6 address.
    InvalidAddress,
    /// The prefix portion is not an unsigned integer.
    InvalidPrefixLength,
    /// The parsed prefix length is invalid for the address family.
    OutOfRange(IpPrefixError),
}

impl fmt::Display for IpPrefixParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefixLength => formatter.write_str("IP prefix must include /length"),
            Self::InvalidAddress => formatter.write_str("invalid IP address in prefix"),
            Self::InvalidPrefixLength => formatter.write_str("invalid IP prefix length"),
            Self::OutOfRange(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for IpPrefixParseError {}

/// A layer-3 address of an interface: the interface's own IP address and the
/// prefix length of its connected network (host bits are expected).
///
/// An IPv4 interface has one primary address and any number of secondary
/// ones; IPv6 addresses have no such role.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InterfaceAddress {
    address: IpAddr,
    prefix_length: u8,
    secondary: bool,
}

impl InterfaceAddress {
    /// Creates an IPv6 address or the primary IPv4 address of an interface.
    pub fn new(address: IpAddr, prefix_length: u8) -> Result<Self, InterfaceAddressError> {
        let maximum = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_length == 0 || prefix_length > maximum {
            return Err(InterfaceAddressError::PrefixLength {
                prefix_length,
                maximum,
            });
        }
        if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
            return Err(InterfaceAddressError::NotUnicast);
        }
        if let IpAddr::V4(v4) = address
            && prefix_length <= 30
        {
            let host_mask = u32::MAX >> prefix_length;
            let host = u32::from(v4) & host_mask;
            if host == 0 || host == host_mask {
                return Err(InterfaceAddressError::NetworkOrBroadcast);
            }
        }
        Ok(Self {
            address,
            prefix_length,
            secondary: false,
        })
    }

    /// Creates a secondary IPv4 address; IPv6 addresses have no secondaries.
    pub fn new_secondary(
        address: IpAddr,
        prefix_length: u8,
    ) -> Result<Self, InterfaceAddressError> {
        if address.is_ipv6() {
            return Err(InterfaceAddressError::SecondaryIpv6);
        }
        Ok(Self {
            secondary: true,
            ..Self::new(address, prefix_length)?
        })
    }

    /// Returns the interface's own address.
    pub const fn address(self) -> IpAddr {
        self.address
    }

    /// Returns the prefix length of the connected network.
    pub const fn prefix_length(self) -> u8 {
        self.prefix_length
    }

    /// Whether this is a secondary IPv4 address.
    pub const fn is_secondary(self) -> bool {
        self.secondary
    }

    /// Whether this is the primary IPv4 address of its interface.
    pub const fn is_primary_ipv4(self) -> bool {
        self.address.is_ipv4() && !self.secondary
    }

    /// Returns the connected network, with the host bits cleared.
    pub fn network(self) -> IpPrefix {
        let address = match self.address {
            IpAddr::V4(v4) => IpAddr::V4(
                (u32::from(v4)
                    & u32::MAX
                        .checked_shl(32 - u32::from(self.prefix_length))
                        .unwrap_or(0))
                .into(),
            ),
            IpAddr::V6(v6) => IpAddr::V6(
                (u128::from(v6)
                    & u128::MAX
                        .checked_shl(128 - u32::from(self.prefix_length))
                        .unwrap_or(0))
                .into(),
            ),
        };
        IpPrefix {
            address,
            prefix_length: self.prefix_length,
        }
    }
}

/// Parses `address/length` as an IPv6 or primary IPv4 address; append
/// ` secondary` for a secondary IPv4 address.
impl FromStr for InterfaceAddress {
    type Err = InterfaceAddressError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (value, secondary) = match value.strip_suffix(" secondary") {
            Some(value) => (value, true),
            None => (value, false),
        };
        let prefix = value
            .parse::<IpPrefix>()
            .map_err(InterfaceAddressError::Parse)?;
        if secondary {
            Self::new_secondary(prefix.address, prefix.prefix_length)
        } else {
            Self::new(prefix.address, prefix.prefix_length)
        }
    }
}

impl fmt::Display for InterfaceAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix_length)?;
        if self.secondary {
            formatter.write_str(" secondary")?;
        }
        Ok(())
    }
}

/// Validation errors for [`InterfaceAddress`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceAddressError {
    /// The prefix length is zero or exceeds the address family's maximum.
    PrefixLength {
        /// Supplied prefix length.
        prefix_length: u8,
        /// Maximum permitted prefix length.
        maximum: u8,
    },
    /// The address is unspecified, loopback or multicast.
    NotUnicast,
    /// An IPv4 address is the network or broadcast address of its prefix.
    NetworkOrBroadcast,
    /// IPv6 addresses cannot be secondary.
    SecondaryIpv6,
    /// The text is not `address/length`.
    Parse(IpPrefixParseError),
}

impl fmt::Display for InterfaceAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrefixLength {
                prefix_length,
                maximum,
            } => write!(
                formatter,
                "interface prefix length {prefix_length} must be 1 through {maximum}"
            ),
            Self::NotUnicast => {
                formatter.write_str("an interface address must be a unicast host address")
            }
            Self::NetworkOrBroadcast => formatter.write_str(
                "an IPv4 interface address must not be its network or broadcast address",
            ),
            Self::SecondaryIpv6 => formatter.write_str("only IPv4 addresses can be secondary"),
            Self::Parse(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for InterfaceAddressError {}

#[cfg(test)]
mod tests {
    #[test]
    fn an_address_set_has_one_primary_and_needs_it_for_secondaries() {
        let a = |text: &str| text.parse::<InterfaceAddress>().unwrap();
        let set = InterfaceAddressSet::new([
            a("198.51.100.1/24 secondary"),
            a("192.0.2.1/24"),
            a("2001:db8::1/64"),
        ])
        .unwrap();
        assert_eq!(set.len(), 3);
        assert!(set.contains_ip("192.0.2.1".parse().unwrap()));
        assert_eq!(
            InterfaceAddressSet::new([a("192.0.2.1/24"), a("192.0.2.1/25")]),
            Err(InterfaceAddressSetError::Duplicate(
                "192.0.2.1".parse().unwrap()
            ))
        );
        assert_eq!(
            InterfaceAddressSet::new([a("192.0.2.1/24"), a("198.51.100.1/24")]),
            Err(InterfaceAddressSetError::SeveralPrimaries)
        );
        assert_eq!(
            InterfaceAddressSet::new([a("198.51.100.1/24 secondary")]),
            Err(InterfaceAddressSetError::SecondaryWithoutPrimary)
        );
        assert!(InterfaceAddressSet::empty().is_empty());
    }

    use super::*;

    #[test]
    fn interface_addresses_are_unicast_hosts_of_their_network() {
        let primary: InterfaceAddress = "192.0.2.1/24".parse().unwrap();
        assert!(primary.is_primary_ipv4());
        assert_eq!(primary.network().to_string(), "192.0.2.0/24");
        let secondary: InterfaceAddress = "198.51.100.9/30 secondary".parse().unwrap();
        assert!(secondary.is_secondary());
        assert_eq!(secondary.to_string(), "198.51.100.9/30 secondary");
        let v6: InterfaceAddress = "2001:db8:1::1/64".parse().unwrap();
        assert!(!v6.is_primary_ipv4());
        assert_eq!(v6.network().to_string(), "2001:db8:1::/64");
        assert_eq!(
            "192.0.2.1/31"
                .parse::<InterfaceAddress>()
                .unwrap()
                .network()
                .to_string(),
            "192.0.2.0/31"
        );
        assert_eq!(
            "192.0.2.0/24".parse::<InterfaceAddress>(),
            Err(InterfaceAddressError::NetworkOrBroadcast)
        );
        assert_eq!(
            "192.0.2.255/24".parse::<InterfaceAddress>(),
            Err(InterfaceAddressError::NetworkOrBroadcast)
        );
        assert_eq!(
            "2001:db8::1/64 secondary".parse::<InterfaceAddress>(),
            Err(InterfaceAddressError::SecondaryIpv6)
        );
        assert_eq!(
            "224.0.0.1/24".parse::<InterfaceAddress>(),
            Err(InterfaceAddressError::NotUnicast)
        );
        assert!(matches!(
            "192.0.2.1/0".parse::<InterfaceAddress>(),
            Err(InterfaceAddressError::PrefixLength { .. })
        ));
    }

    #[test]
    fn interface_names_reject_empty_and_control_characters() {
        assert_eq!(InterfaceName::new("  "), Err(InterfaceNameError::Empty));
        assert_eq!(
            InterfaceName::new("eth\n0"),
            Err(InterfaceNameError::ControlCharacter)
        );
        assert_eq!(
            InterfaceName::new("Ethernet 1/1").unwrap().as_str(),
            "Ethernet 1/1"
        );
    }

    #[test]
    fn prefixes_validate_both_address_families() {
        assert_eq!(
            "192.0.2.1/32".parse::<IpPrefix>().unwrap().prefix_length(),
            32
        );
        assert_eq!(
            "2001:db8::1/128"
                .parse::<IpPrefix>()
                .unwrap()
                .prefix_length(),
            128
        );
        assert_eq!(
            "192.0.2.1/33".parse::<IpPrefix>(),
            Err(IpPrefixParseError::OutOfRange(IpPrefixError {
                prefix_length: 33,
                maximum: 32,
            }))
        );
    }
}

/// The complete set of layer-3 addresses an interface holds: at most one
/// address per IP, at most one primary IPv4 address, and secondary IPv4
/// addresses only beside a primary one.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct InterfaceAddressSet(BTreeMap<IpAddr, InterfaceAddress>);

impl InterfaceAddressSet {
    /// No addresses.
    pub const fn empty() -> Self {
        Self(BTreeMap::new())
    }

    /// Validates `addresses` as one interface's complete set.
    pub fn new(
        addresses: impl IntoIterator<Item = InterfaceAddress>,
    ) -> Result<Self, InterfaceAddressSetError> {
        let mut set = BTreeMap::new();
        for address in addresses {
            if set.insert(address.address(), address).is_some() {
                return Err(InterfaceAddressSetError::Duplicate(address.address()));
            }
        }
        let primaries = set.values().filter(|a| a.is_primary_ipv4()).count();
        if primaries > 1 {
            return Err(InterfaceAddressSetError::SeveralPrimaries);
        }
        if primaries == 0 && set.values().any(|a| a.is_secondary()) {
            return Err(InterfaceAddressSetError::SecondaryWithoutPrimary);
        }
        Ok(Self(set))
    }

    /// The addresses, sorted by IP.
    pub fn iter(&self) -> impl Iterator<Item = InterfaceAddress> + '_ {
        self.0.values().copied()
    }

    /// Whether the set holds an address with this IP.
    pub fn contains_ip(&self, address: IpAddr) -> bool {
        self.0.contains_key(&address)
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of addresses.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// Validation errors for [`InterfaceAddressSet`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceAddressSetError {
    /// The IP appears more than once.
    Duplicate(IpAddr),
    /// More than one primary IPv4 address.
    SeveralPrimaries,
    /// A secondary IPv4 address without a primary one.
    SecondaryWithoutPrimary,
}

impl fmt::Display for InterfaceAddressSetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(address) => write!(formatter, "address {address} is listed twice"),
            Self::SeveralPrimaries => {
                formatter.write_str("an interface has at most one primary IPv4 address")
            }
            Self::SecondaryWithoutPrimary => {
                formatter.write_str("a secondary IPv4 address needs a primary address")
            }
        }
    }
}

impl std::error::Error for InterfaceAddressSetError {}
