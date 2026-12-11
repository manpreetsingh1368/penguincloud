use std::{collections::BTreeSet, io::Read, net::IpAddr, time::Duration};

use penguincloud_protocol::{MAX_RELAY_BYTES, MAX_RELAY_OBJECTS};
use reqwest::{
    Url,
    blocking::{Client, Response},
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
};

use crate::{Error, Result, envelope::Id};

pub(crate) struct Remote {
    client: Client,
    base: Url,
    authorization: HeaderValue,
}

impl Remote {
    pub(crate) fn new(endpoint: &str, token: &str) -> Result<Self> {
        let base = Url::parse(endpoint).map_err(|_| Error::Configuration)?;
        if base.scheme() != "http"
            || !base.host_str().is_some_and(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            })
            || !base.username().is_empty()
            || base.password().is_some()
            || base.path() != "/"
            || base.query().is_some()
            || base.fragment().is_some()
            || token.len() != 64
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Configuration);
        }
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| Error::Configuration)?;
        authorization.set_sensitive(true);
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(8))
            .build()?;
        Ok(Self {
            client,
            base,
            authorization,
        })
    }

    pub(crate) fn endpoint(&self) -> &str {
        self.base.as_str()
    }

    pub(crate) fn list(&self) -> Result<BTreeSet<Id>> {
        let response = self
            .client
            .get(self.url(None)?)
            .header(AUTHORIZATION, self.authorization.clone())
            .send()?;
        check_status(&response, &[200])?;
        let body = bounded(response, MAX_RELAY_OBJECTS * 40 + 2)?;
        let entries: Vec<String> = serde_json::from_slice(&body).map_err(|_| Error::Revision)?;
        if entries.len() > MAX_RELAY_OBJECTS {
            return Err(Error::Limit);
        }
        let ids: BTreeSet<_> = entries
            .iter()
            .map(|entry| Id::parse(entry))
            .collect::<Result<_>>()?;
        if ids.len() != entries.len() {
            return Err(Error::Revision);
        }
        Ok(ids)
    }

    pub(crate) fn get(&self, id: Id) -> Result<Vec<u8>> {
        let response = self
            .client
            .get(self.url(Some(id))?)
            .header(AUTHORIZATION, self.authorization.clone())
            .send()?;
        check_status(&response, &[200])?;
        bounded(response, MAX_RELAY_BYTES)
    }

    pub(crate) fn put(&self, id: Id, wire: Vec<u8>) -> Result<()> {
        let response = self
            .client
            .put(self.url(Some(id))?)
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(wire)
            .send()?;
        check_status(&response, &[201, 204])
    }

    fn url(&self, id: Option<Id>) -> Result<Url> {
        let path = match id {
            Some(id) => format!("/v1/sync/{id}"),
            None => "/v1/sync".to_owned(),
        };
        self.base.join(&path).map_err(|_| Error::Configuration)
    }
}

fn check_status(response: &Response, expected: &[u16]) -> Result<()> {
    let status = response.status().as_u16();
    if expected.contains(&status) {
        return Ok(());
    }
    Err(Error::Status(status))
}

fn bounded(response: Response, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    response.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
