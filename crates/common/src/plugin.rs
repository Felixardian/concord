//! What the configuration and the transports share of the layers that disguise a connection.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimpleObfsMode {
    Http,
    Tls,
}

impl SimpleObfsMode {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "http" => Some(SimpleObfsMode::Http),
            "tls" => Some(SimpleObfsMode::Tls),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowTlsVersion {
    V1,
    V2,
    V3,
}

impl ShadowTlsVersion {
    pub fn from_number(number: i64) -> Option<Self> {
        match number {
            1 => Some(ShadowTlsVersion::V1),
            2 => Some(ShadowTlsVersion::V2),
            3 => Some(ShadowTlsVersion::V3),
            _ => None,
        }
    }
}
