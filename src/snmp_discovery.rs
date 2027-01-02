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
    pub interfaces: Vec<SnmpInterface>,
    pub neighbors: Vec<SnmpNeighbor>,
    pub vlans: Vec<SnmpVlan>,
}

#[derive(Clone, Debug, Default)]
pub struct SnmpInterface {
    pub index: u32,
    pub description: String,
    pub mac_address: String,
    pub admin_status: String,
    pub oper_status: String,
    pub mtu: String,
    pub speed: String,
}

#[derive(Clone, Debug, Default)]
pub struct SnmpNeighbor {
    pub local_port: String,
    pub remote_system: String,
    pub remote_description: String,
    pub remote_port: String,
    pub chassis_id: String,
}

#[derive(Clone, Debug, Default)]
pub struct SnmpVlan {
    pub vlan_id: String,
    pub name: String,
    pub member_ports: String,
}

#[derive(Debug)]
pub struct SnmpV3Credentials {
    pub target: String,
    pub username: String,
    pub authentication_password: String,
    pub privacy_password: String,
}

fn read_value(session: &mut SyncSession, oid: &[u64]) -> Result<String, String> {
    let oid = Oid::from(oid).map_err(|_| "Invalid SNMP object identifier.".to_string())?;

    // The agent may report updated engine time/boots after discovery or reboot.
    // Retry once using the refreshed USM security state.
    let mut response = match session.get(&oid) {
        Ok(response) => response,
        Err(snmp2::Error::AuthUpdated) => session
            .get(&oid)
            .map_err(|error| format!("SNMP request failed: {error}"))?,
        Err(error) => return Err(format!("SNMP request failed: {error}")),
    };

    let Some((_returned_oid, value)) = response.varbinds.next() else {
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

fn oid_from_dotted(value: &str) -> Result<Oid<'static>, String> {
    let mut parts = Vec::new();
    for part in value.split('.') {
        if part.is_empty() {
            continue;
        }
        let number = part.parse::<u64>().map_err(|_| {
            "The SNMP agent returned an object identifier with a non-numeric component.".to_string()
        })?;
        parts.push(number);
    }
    if parts.is_empty() {
        return Err("The SNMP agent returned an empty object identifier.".into());
    }
    Oid::from(parts.as_slice())
        .map(|oid| oid.to_owned())
        .map_err(|_| "The SNMP agent returned an invalid object identifier.".to_string())
}

fn value_to_text(value: Value<'_>) -> String {
    match value {
        Value::OctetString(bytes) => {
            if bytes
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
            {
                String::from_utf8_lossy(bytes).trim().to_string()
            } else {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            }
        }
        Value::ObjectIdentifier(value) => value.to_string(),
        Value::Timeticks(value) => format!("{value} ticks"),
        Value::Integer(value) => value.to_string(),
        Value::Counter32(value) => value.to_string(),
        Value::Unsigned32(value) => value.to_string(),
        Value::Counter64(value) => value.to_string(),
        other => format!("{other:?}"),
    }
}

fn walk_interface_column(
    session: &mut SyncSession,
    base_oid: &[u64],
) -> Result<std::collections::BTreeMap<u32, String>, String> {
    let base = base_oid
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let mut cursor = Oid::from(base_oid).map_err(|_| "Invalid interface table OID.".to_string())?;
    let mut values = std::collections::BTreeMap::new();

    // Bound each column walk so a misbehaving agent cannot make discovery unbounded.
    for _ in 0..512 {
        let mut response = match session.getnext(&cursor) {
            Ok(response) => response,
            Err(snmp2::Error::AuthUpdated) => session
                .getnext(&cursor)
                .map_err(|error| format!("SNMP interface query failed: {error}"))?,
            Err(error) => return Err(format!("SNMP interface query failed: {error}")),
        };
        let Some((returned_oid, value)) = response.varbinds.next() else {
            break;
        };
        let returned = returned_oid.to_string();
        let Some(suffix) = returned.strip_prefix(&(base.clone() + ".")) else {
            break;
        };
        let Ok(index) = suffix.parse::<u32>() else {
            break;
        };
        values.insert(index, value_to_text(value));
        cursor = oid_from_dotted(&returned)?;
    }
    Ok(values)
}

fn walk_indexed_column(
    session: &mut SyncSession,
    base_oid: &[u64],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let base = base_oid
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let mut cursor = Oid::from(base_oid).map_err(|_| "Invalid SNMP table OID.".to_string())?;
    let mut values = std::collections::BTreeMap::new();
    for _ in 0..512 {
        let mut response = match session.getnext(&cursor) {
            Ok(response) => response,
            Err(snmp2::Error::AuthUpdated) => session
                .getnext(&cursor)
                .map_err(|error| format!("SNMP table query failed: {error}"))?,
            Err(error) => return Err(format!("SNMP table query failed: {error}")),
        };
        let Some((returned_oid, value)) = response.varbinds.next() else {
            break;
        };
        let returned = returned_oid.to_string();
        let Some(suffix) = returned.strip_prefix(&(base.clone() + ".")) else {
            break;
        };
        values.insert(suffix.to_string(), value_to_text(value));
        cursor = oid_from_dotted(&returned)?;
    }
    Ok(values)
}

fn discover_lldp_neighbors(session: &mut SyncSession) -> Result<Vec<SnmpNeighbor>, String> {
    // LLDP-MIB remote table; indexes are timeMark.localPortNum.remIndex.
    let base = [1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];
    let systems = walk_indexed_column(session, &[base.as_slice(), &[9]].concat())?;
    let descriptions = walk_indexed_column(session, &[base.as_slice(), &[10]].concat())?;
    let ports = walk_indexed_column(session, &[base.as_slice(), &[7]].concat())?;
    let chassis = walk_indexed_column(session, &[base.as_slice(), &[5]].concat())?;
    let mut rows = Vec::new();
    for (suffix, remote_system) in systems {
        let parts = suffix.split('.').collect::<Vec<_>>();
        if parts.len() != 3 {
            continue;
        }
        rows.push(SnmpNeighbor {
            local_port: parts[1].to_string(),
            remote_system,
            remote_description: descriptions.get(&suffix).cloned().unwrap_or_default(),
            remote_port: ports.get(&suffix).cloned().unwrap_or_default(),
            chassis_id: chassis.get(&suffix).cloned().unwrap_or_default(),
        });
    }
    Ok(rows)
}

fn discover_vlans(session: &mut SyncSession) -> Result<Vec<SnmpVlan>, String> {
    // Q-BRIDGE-MIB static VLAN names, and per-port PVIDs from Q-BRIDGE-MIB.
    let names = walk_indexed_column(session, &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1])?;
    let pvids = walk_indexed_column(session, &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1])?;
    let mut members: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (port, vlan) in pvids {
        members.entry(vlan).or_default().push(port);
    }
    let mut ids = std::collections::BTreeSet::new();
    ids.extend(names.keys().cloned());
    ids.extend(members.keys().cloned());
    Ok(ids
        .into_iter()
        .map(|vlan_id| SnmpVlan {
            name: names.get(&vlan_id).cloned().unwrap_or_else(|| "—".into()),
            member_ports: members
                .get(&vlan_id)
                .map(|ports| ports.join(", "))
                .unwrap_or_else(|| "—".into()),
            vlan_id,
        })
        .collect())
}

fn discover_interfaces(session: &mut SyncSession) -> Result<Vec<SnmpInterface>, String> {
    // IF-MIB columns, indexed by ifIndex.
    let descriptions = walk_interface_column(session, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2])?;
    let macs = walk_interface_column(session, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6])?;
    let mtu = walk_interface_column(session, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 4])?;
    let speed = walk_interface_column(session, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5])?;
    let admin = walk_interface_column(session, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7])?;
    let oper = walk_interface_column(session, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8])?;

    let mut rows = Vec::new();
    for (index, description) in descriptions {
        let status = |map: &std::collections::BTreeMap<u32, String>| match map
            .get(&index)
            .map(String::as_str)
        {
            Some("1") => "Up".to_string(),
            Some("2") => "Down".to_string(),
            Some("3") => "Testing".to_string(),
            Some(value) => value.to_string(),
            None => "Unknown".to_string(),
        };
        rows.push(SnmpInterface {
            index,
            description,
            mac_address: macs
                .get(&index)
                .cloned()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "—".into()),
            admin_status: status(&admin),
            oper_status: status(&oper),
            mtu: mtu.get(&index).cloned().unwrap_or_else(|| "—".into()),
            speed: speed.get(&index).cloned().unwrap_or_else(|| "—".into()),
        });
    }
    Ok(rows)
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

    let mut session = SyncSession::new_v3(&target, Some(Duration::from_secs(3)), 0, security)
        .map_err(|error| format!("Could not create SNMPv3 session: {error}"))?;

    session
        .init()
        .map_err(|error| format!("SNMPv3 engine discovery failed: {error}"))?;

    let system_name = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 5, 0])?;
    let system_description = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 1, 0])?;
    let object_identifier = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 2, 0])?;
    let uptime_ticks = read_value(&mut session, &[1, 3, 6, 1, 2, 1, 1, 3, 0])?;
    let interfaces = discover_interfaces(&mut session)?;
    let neighbors = discover_lldp_neighbors(&mut session)?;
    let vlans = discover_vlans(&mut session)?;

    Ok(SnmpSystemInfo {
        target,
        system_name,
        system_description,
        object_identifier,
        uptime_ticks,
        interfaces,
        neighbors,
        vlans,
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
        assert_eq!(
            Oid::from(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap().to_string(),
            "1.3.6.1.2.1.1.1.0"
        );
        assert_eq!(
            Oid::from(&[1, 3, 6, 1, 2, 1, 1, 5, 0]).unwrap().to_string(),
            "1.3.6.1.2.1.1.5.0"
        );
    }

    #[test]
    fn rejects_incomplete_snmpv3_credentials_before_querying() {
        let error = probe_system(SnmpV3Credentials {
            target: "not-an-ip".into(),
            username: "monitor".into(),
            authentication_password: "authpass1".into(),
            privacy_password: "privpass1".into(),
        })
        .expect_err("hostname targets are rejected");
        assert!(error.contains("IPv4 or IPv6"));

        let error = probe_system(SnmpV3Credentials {
            target: "192.0.2.10".into(),
            username: " ".into(),
            authentication_password: "authpass1".into(),
            privacy_password: "privpass1".into(),
        })
        .expect_err("blank usernames are rejected");
        assert!(error.contains("username"));

        let error = probe_system(SnmpV3Credentials {
            target: "192.0.2.10".into(),
            username: "monitor".into(),
            authentication_password: "short".into(),
            privacy_password: "privpass1".into(),
        })
        .expect_err("short passphrases are rejected");
        assert!(error.contains("8 characters"));
    }

    #[test]
    fn parses_dotted_snmp_oids_and_rejects_invalid_components() {
        assert_eq!(
            oid_from_dotted("1.3.6.1.2.1.2.2.1.2.7")
                .unwrap()
                .to_string(),
            "1.3.6.1.2.1.2.2.1.2.7"
        );
        assert!(oid_from_dotted("1.3.6.1.2.1.2.2.1.2.x").is_err());
    }
}
