//! Lookup against an operator-supplied database. Addresses stay on the server.

use hodor_session::api::{Geolocation, Place};
use maxminddb::{Reader, geoip2};
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

const MAX_BYTES: u64 = 512 * 1024 * 1024;

struct Snapshot {
    reader: Reader<Vec<u8>>,
    version: (u64, SystemTime),
}

/// A database whose replacement takes effect only after successful validation.
pub struct Database {
    path: PathBuf,
    current: RwLock<Snapshot>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn read(path: &Path) -> io::Result<Snapshot> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(io::Error::other(
            "expected a regular database file up to 512 MiB",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(io::Error::other("database size changed during load"));
    }
    let reader = Reader::from_source(bytes).map_err(io::Error::other)?;
    let kind = reader.metadata().database_type.to_ascii_lowercase();
    if !kind.contains("city") && !kind.contains("country") {
        return Err(io::Error::other("expected a city or country database"));
    }
    Ok(Snapshot {
        reader,
        version: (meta.len(), meta.modified()?),
    })
}

impl Database {
    /// Open a city or country database in memory.
    ///
    /// # Errors
    /// Refuses unreadable, oversized, malformed or incompatible files.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            current: RwLock::new(read(path)?),
            path: path.to_owned(),
        })
    }

    /// Replace a changed database without holding the read lock during I/O.
    ///
    /// # Errors
    /// On failure the previous snapshot remains in service.
    pub fn reload(&self) -> io::Result<bool> {
        let meta = self.path.metadata()?;
        let version = (meta.len(), meta.modified()?);
        if version
            == self
                .current
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .version
        {
            return Ok(false);
        }
        let fresh = read(&self.path)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = fresh;
        Ok(true)
    }
}

fn public(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_link_local()
                || ip.is_loopback()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..=19).contains(&b)))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && !(a == 0x2001 && (b == 0x0db8 || b < 0x200))
                && !(a == 0x3fff && b < 0x1000)
                && a != 0x2002
        }
    }
}

impl Geolocation for Database {
    fn locate(&self, address: IpAddr) -> Option<Place> {
        if !public(address) {
            return None;
        }
        let data = self.current.read().unwrap_or_else(|e| e.into_inner());
        let found = data.reader.lookup(address.to_canonical()).ok()?;
        let city = found.decode::<geoip2::City<'_>>().ok()??;
        let code = city.country.iso_code?;
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let region = city
            .subdivisions
            .first()
            .and_then(|r| r.names.english)
            .map(|s| s.chars().take(100).collect());
        let coordinates = city
            .location
            .latitude
            .zip(city.location.longitude)
            .filter(|(lat, lon)| (-90.0..=90.0).contains(lat) && (-180.0..=180.0).contains(lon))
            .map(|(lat, lon)| (lat.round() as i16, lon.round() as i16));
        Some(Place {
            country: code.to_owned(),
            region,
            coordinates,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_reserved_and_mapped_addresses_are_excluded() {
        for address in [
            "127.0.0.1",
            "::1",
            "::ffff:192.168.0.1",
            "10.1.2.3",
            "203.0.113.2",
            "100.64.0.1",
            "169.254.1.2",
            "2001:db8::1",
            "fc00::2",
            "fe80::1",
            "224.0.0.1",
        ] {
            assert!(!public(address.parse().expect("test IP")), "{address}");
        }
        assert!(public("8.8.8.8".parse().expect("IPv4")));
        assert!(public("2606:4700:4700::1111".parse().expect("IPv6")));
    }

    #[test]
    fn invalid_database_is_refused() {
        assert!(
            Database::open(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("Cargo.toml")
                    .as_path()
            )
            .is_err()
        );
    }
}
