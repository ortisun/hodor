//! Facts that a tenant may choose to read in a conditional step.
use hodor_kernel::{DomainError, TenantContext, Timestamp, UserId};
use hodor_session::api::{Place, SessionService};
use std::net::IpAddr;

/// Signals are inputs to the flow. They grant no authentication method.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskSignals {
    /// The person has not used this device recently.
    pub new_device: bool,
    /// An unexpired trust given by this person to the current browser.
    pub trusted_device: bool,
    /// The network is absent from recent completed sign-ins.
    pub new_address: bool,
    /// The country is absent from recent completed sign-ins.
    pub new_country: bool,
    /// A movement over 500 km at more than 1,000 km/h.
    pub impossible_travel: bool,
    /// No country could be determined.
    pub place_unknown: bool,
}

/// Supplies facts once the person has proved a factor.
#[async_trait::async_trait]
pub trait RiskSignalSource: Send + Sync {
    /// Evaluate a person within one tenant at the beginning of a sign-in.
    ///
    /// # Errors
    /// Returns an error if the history cannot be read.
    async fn signals(
        &self,
        tenant: &TenantContext,
        user: UserId,
        address: Option<IpAddr>,
        at: Timestamp,
    ) -> Result<RiskSignals, DomainError>;
}

fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4((u32::from(a) & 0xffff_ff00).into()),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & (u128::MAX << 64)).into()),
    }
}

fn travel(from: &Place, to: &Place, elapsed: time::Duration) -> bool {
    let Some(((lat1, lon1), (lat2, lon2))) = from.coordinates.zip(to.coordinates) else {
        return false;
    };
    let (x, y) = (f64::from(lat1).to_radians(), f64::from(lat2).to_radians());
    let dl = f64::from(lon2 - lon1).to_radians();
    let a = ((y - x) / 2.0).sin().powi(2) + x.cos() * y.cos() * (dl / 2.0).sin().powi(2);
    let km = 12_742.0 * a.clamp(0.0, 1.0).sqrt().asin();
    km >= 500.0 && km * 3600.0 > 1000.0 * elapsed.as_seconds_f64()
}

#[async_trait::async_trait]
impl RiskSignalSource for SessionService {
    async fn signals(
        &self,
        tenant: &TenantContext,
        user: UserId,
        address: Option<IpAddr>,
        at: Timestamp,
    ) -> Result<RiskSignals, DomainError> {
        let (new_device, trusted_device) = self.device_signals(tenant, user).await?;
        let Some(address) = address else {
            return Ok(RiskSignals {
                new_device,
                trusted_device,
                place_unknown: true,
                ..RiskSignals::default()
            });
        };
        let current = self.locate(address);
        let recent = self.completed_sign_ins(tenant, user).await?;
        let mut signals = RiskSignals {
            new_device,
            trusted_device,
            new_address: true,
            new_country: current.is_some(),
            place_unknown: current.is_none(),
            impossible_travel: false,
        };
        for (index, row) in recent
            .iter()
            .filter(|row| row.recorded_at <= at && at - row.recorded_at <= time::Duration::days(90))
            .enumerate()
        {
            let previous = row.client.address.as_deref().and_then(|s| s.parse().ok());
            if previous.map(network) == Some(network(address)) {
                signals.new_address = false;
            }
            if let Some(place) = &current {
                if row
                    .location
                    .as_ref()
                    .is_some_and(|p| p.country == place.country)
                {
                    signals.new_country = false;
                }
                if index == 0
                    && let Some(prior) = previous.and_then(|ip| self.locate(ip))
                {
                    signals.impossible_travel = travel(&prior, place, at - row.recorded_at);
                }
            }
        }
        Ok(signals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn networks_are_canonical_and_only_compare_the_prefix() {
        let prefix = |s: &str| network(s.parse().expect("IP"));
        assert_eq!(prefix("203.0.113.2"), prefix("::ffff:203.0.113.99"));
        assert_ne!(prefix("203.0.112.2"), prefix("203.0.113.2"));
        assert_eq!(prefix("2001:db8::1"), prefix("2001:db8::1234"));
        assert_ne!(prefix("2001:db8::1"), prefix("2001:db8:0:1::1"));
    }

    #[test]
    fn long_and_fast_travel_needs_both_coordinates() {
        let place = |coordinates| Place {
            country: "GB".into(),
            region: None,
            coordinates,
        };
        let london = place(Some((51, 0)));
        let other = place(Some((-24, -47)));
        assert!(travel(&london, &other, time::Duration::hours(1)));
        assert!(!travel(&london, &other, time::Duration::hours(15)));
        assert!(!travel(
            &london,
            &place(Some((52, 0))),
            time::Duration::seconds(5)
        ));
        assert!(!travel(&london, &place(None), time::Duration::hours(1)));
        assert!(!travel(
            &place(Some((0, 179))),
            &place(Some((0, -179))),
            time::Duration::seconds(1)
        ));
    }
}
