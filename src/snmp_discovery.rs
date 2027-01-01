use snmp2::{
    v3::{Auth, AuthProtocol, Cipher, Security},
    Oid, SyncSession, Value,
};
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::mpsc::Sender,
    time::Duration,
};

#[derive(Clone, Debug)]
pub struct SnmpSystemInfo {
    pub target: String,
    pub system_name: String,
    pub system_description: String,
    pub object_identifier: String,
    pub uptime_ticks: String,
}

#[derive(Debug)]
pub struct SnmpV3Credentials {
    pub target: String,
    pub username: String,
    pub authentication_password: String,
    pub privacy_password: String,
}

fn read_value(session: &mut SyncSession, oid: &[u32]) -> Result<String, String> {
    let oid = Oid::from(oid).ok_or_else(|| "Invalid SNMP object identifier.".to_string())?;

    // The agent may report updated engine time/boots after discovery or reboot.
    // Retry once using the refreshed USM security state.
    let response = match session.get(&oid) {
        Ok(response) => response,
        Err(snmp2::Error::AuthUpdated) => session
            .get(&oid)
            .map_err(|error| format!("SNMP request failed: {error}"))?,
        Err(error) => return Err(format!("SNMP request failed: {error}")),
    };

    let Some((_returned_oid, value)) = response.varbinds.into_iter().next() else {
        return Err("The SNMP agent returned no value for a requested system attribute.".into());
    };

    match value {
        Value::OctetString(bytes) => Ok(String::from_utf8_lossy(bytes).trim().to_string()),
        Value::ObjectIdentifier(value) => Ok(value.to_string()),
        Value::Timeticks(ticks) => Ok(format!("{ticks} ticks")),
        Value::Integer(value) => Ok(value.to_string()),
        other => Ok(format!("{other:?}")),
    }
}

/// Read-only SNMPv3 system identity probe. This function deliberately exposes
/// GET only; no SET operation is available through the WITN discovery layer.
pub fn probe_system(credentials: SnmpV3Credentials) -> Result<SnmpSystemInfo, String> {
    let ip = IpAddr::from_str(credentials.target.trim())
        .map_err(|_| "Enter a valid IPv4 or IPv6 address for the SNMP target.".to_string())?;
    let target = SocketAddr::new(ip, 161).to_string();

    if credentials.username.trim().is_empty() {
        return Err("SNMPv3 username is required.".into());
    }
    if credentials.authentication_password.len() < 8 || credentials.privacy_password.len() < 8 {
        return Err("SNMPv3 authentication and privacy passphrases must each contain at least 8 characters.".into());
    }

    let security = Security::new(
        credentials.username.trim().as_bytes(),
        credentials.authentication_password.as_bytes(),
    )
    .with_auth_protocol(AuthProtocol::Sha256)
    .with_auth(Auth::AuthPriv {
        cipher: Cipher::Aes128,
        privacy_password: credentials.privacy_password.as_bytes().to_vec(),
    });

    let mut session = SyncSession::new_v3(
        &target,
        Some(Duration::from_secs(3)),
        0,
        security,
    )
    .map_err(|error| format!("Could not create SNMPv3 session: {error}"))?;

    session
        .init()
        .map_err(|error| format!("SNMPv3 engine discovery failed: {error}"))?;

    let system_name = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 5, 0])?;
    let system_description = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 1, 0])?;
    let object_identifier = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 2, 0])?;
    let uptime_ticks = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 3, 0])?;

    Ok(SnmpSystemInfo {
        target,
        system_name,
        system_description,
        object_identifier,
        uptime_ticks,
    })
}

pub fn start_probe(credentials: SnmpV3Credentials, sender: Sender<Result<SnmpSystemInfo, String>>) {
    std::thread::spawn(move || {
        let result = probe_system(credentials);
        let _ = sender.send(result);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ip_addresses_only_for_targets() {
        assert!("192.0.2.10".parse::<IpAddr>().is_ok());
        assert!("router.example".parse::<IpAddr>().is_err());
    }

    #[test]
    fn system_oids_have_expected_standard_lengths() {
        assert_eq!(Oid::from(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap().to_string(), "1.3.6.1.2.1.1.1.0");
        assert_eq!(Oid::from(&[1, 3, 6, 1, 2, 1, 1, 5, 0]).unwrap().to_string(), "1.3.6.1.2.1.1.5.0");
    }
}
