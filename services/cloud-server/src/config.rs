use std::{
    env,
    error::Error,
    fmt,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

const BIND: &str = "PENGUINCLOUD_BIND";
const TIMEOUT: &str = "PENGUINCLOUD_REQUEST_TIMEOUT_MS";
const BODY_LIMIT: &str = "PENGUINCLOUD_MAX_BODY_BYTES";

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub(crate) bind: SocketAddr,
    pub(crate) request_timeout: Duration,
    pub(crate) max_body_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError {
    variable: &'static str,
    requirement: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.variable, self.requirement)
    }
}

impl Error for ConfigError {}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
            request_timeout: Duration::from_secs(5),
            max_body_bytes: 8192,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(|key| match env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(env::VarError::NotPresent) => Ok(None),
            Err(env::VarError::NotUnicode(_)) => Err(ConfigError {
                variable: key,
                requirement: "must contain valid Unicode",
            }),
        })
    }

    pub fn bind_address(self) -> SocketAddr {
        self.bind
    }

    fn load(
        lookup: impl Fn(&'static str) -> Result<Option<String>, ConfigError>,
    ) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        let bind = match lookup(BIND)? {
            Some(value) => value
                .parse::<SocketAddr>()
                .ok()
                .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
                .ok_or(ConfigError {
                    variable: BIND,
                    requirement: "must be a loopback IP address with a nonzero port",
                })?,
            None => defaults.bind,
        };
        let request_timeout = Duration::from_millis(bounded_number(
            lookup(TIMEOUT)?,
            TIMEOUT,
            defaults.request_timeout.as_millis() as usize,
            30_000,
        )? as u64);
        let max_body_bytes = bounded_number(
            lookup(BODY_LIMIT)?,
            BODY_LIMIT,
            defaults.max_body_bytes,
            65_536,
        )?;

        Ok(Self {
            bind,
            request_timeout,
            max_body_bytes,
        })
    }
}

fn bounded_number(
    value: Option<String>,
    variable: &'static str,
    default: usize,
    maximum: usize,
) -> Result<usize, ConfigError> {
    let Some(value) = value else {
        return Ok(default);
    };
    value
        .parse::<usize>()
        .ok()
        .filter(|number| (1..=maximum).contains(number))
        .ok_or(ConfigError {
            variable,
            requirement: match variable {
                TIMEOUT => "must be an integer in 1..=30000",
                _ => "must be an integer in 1..=65536",
            },
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_local_and_bounded() {
        let config = Config::load(|_| Ok(None)).unwrap();
        assert_eq!(config.bind.to_string(), "127.0.0.1:8080");
        assert_eq!(config.request_timeout, Duration::from_secs(5));
        assert_eq!(config.max_body_bytes, 8192);
    }

    #[test]
    fn invalid_settings_are_rejected_without_echoing_values() {
        for (key, value) in [
            (BIND, "0.0.0.0:8080"),
            (BIND, "[::]:8080"),
            (BIND, "127.0.0.1:0"),
            (BIND, "private-value"),
            (TIMEOUT, "0"),
            (TIMEOUT, "30001"),
            (BODY_LIMIT, "-1"),
            (BODY_LIMIT, "65537"),
        ] {
            let error = Config::load(|name| Ok((name == key).then(|| value.into()))).unwrap_err();
            assert_eq!(error.variable, key);
            assert!(!error.to_string().contains("private-value"));
        }
    }

    #[test]
    fn accepts_loopback_overrides() {
        let config = Config::load(|name| {
            Ok(Some(
                match name {
                    BIND => "[::1]:9090",
                    TIMEOUT => "10",
                    BODY_LIMIT => "1024",
                    _ => unreachable!(),
                }
                .into(),
            ))
        })
        .unwrap();
        assert_eq!(config.bind.to_string(), "[::1]:9090");
        assert_eq!(config.request_timeout, Duration::from_millis(10));
        assert_eq!(config.max_body_bytes, 1024);
    }
}
