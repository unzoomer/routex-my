use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use boringtun::x25519;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::Path,
};

#[cfg(windows)]
use std::net::SocketAddrV4;

#[cfg(windows)]
#[derive(Clone)]
pub struct Config {
    pub private_key: [u8; 32],
    pub server_addr: SocketAddrV4,
    pub server_public_key: [u8; 32],
    pub client_ip: Ipv4Addr,
}

// server/internal/api/api.go issues a bare address, with .1 reserved for wg0.
fn in_pool(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [10, 0, 0, 2..=254])
}

#[derive(Deserialize)]
struct RegisterResponse {
    success: bool,
    client_ip: Ipv4Addr,
}

fn parse_registration(response: &[u8]) -> Result<Ipv4Addr> {
    let reply: RegisterResponse = serde_json::from_slice(response)
        .map_err(|_| anyhow::anyhow!("Invalid WireGuard registration response"))?;
    ensure!(reply.success, "WireGuard registration failed");
    ensure!(in_pool(reply.client_ip), "Invalid WireGuard client address");
    Ok(reply.client_ip)
}

#[derive(Serialize, Deserialize)]
struct Assignment {
    public_key: String,
    client_ip: Ipv4Addr,
}

fn load_assignment(
    path: &Path,
    public_key: &str,
    register: impl FnOnce(&str) -> Result<Vec<u8>>,
) -> Result<Ipv4Addr> {
    let saved = match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<Assignment>(&bytes).ok(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    if let Some(saved) =
        saved.filter(|saved| saved.public_key == public_key && in_pool(saved.client_ip))
    {
        return Ok(saved.client_ip);
    }
    // Old installations only have client.key. The API is idempotent by public key.
    let client_ip = parse_registration(&register(public_key)?)?;
    let assignment = Assignment {
        public_key: public_key.to_owned(),
        client_ip,
    };
    fs::write(path, serde_json::to_vec(&assignment)?)?;
    Ok(client_ip)
}

fn load_identity(
    dir: &Path,
    register: impl FnOnce(&str) -> Result<Vec<u8>>,
) -> Result<([u8; 32], Ipv4Addr)> {
    let path = dir.join("client.key");
    let private_key = match fs::read_to_string(&path) {
        Ok(saved) => decode_key(saved.trim())?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // A simultaneous first launch must never replace another identity.
            let bytes: [u8; 32] = rand::random();
            fs::File::create_new(&path)?.write_all(STANDARD.encode(bytes).as_bytes())?;
            bytes
        }
        Err(err) => return Err(err.into()),
    };
    let public = x25519::PublicKey::from(&x25519::StaticSecret::from(private_key));
    let client_ip = load_assignment(
        &dir.join("client.json"),
        &STANDARD.encode(public.as_bytes()),
        register,
    )?;
    Ok((private_key, client_ip))
}

#[cfg(windows)]
impl Config {
    pub fn load_or_create() -> Result<Self> {
        let dir = dirs::data_local_dir()
            .ok_or_else(|| anyhow::anyhow!("Local application data directory unavailable"))?
            .join("RouteX");
        fs::create_dir_all(&dir)?;
        let (private_key, client_ip) = load_identity(&dir, register_key)?;
        Ok(Self {
            private_key,
            server_addr: "139.100.219.5:51820".parse()?,
            server_public_key: decode_key("s8qNGa7xgugqUQSpLEgiLRo6yrNRcAZFc3zPn5zQMmw=")?,
            client_ip,
        })
    }
}

fn decode_key(encoded: &str) -> Result<[u8; 32]> {
    STANDARD
        .decode(encoded)
        .map_err(|_| anyhow::anyhow!("Invalid WireGuard key encoding"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid WireGuard key length"))
}

#[cfg(windows)]
fn register_key(public_key: &str) -> Result<Vec<u8>> {
    crate::http::post_json(
        "http://139.100.219.5:8080/api/register",
        serde_json::json!({ "public_key": public_key }),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_validates_the_api_pool_and_success_flag() {
        for ip in ["10.0.0.2", "10.0.0.254"] {
            let json = serde_json::json!({"success": true, "message": "already registered", "client_ip": ip});
            assert_eq!(
                parse_registration(json.to_string().as_bytes()).unwrap(),
                ip.parse::<Ipv4Addr>().unwrap()
            );
        }
        for bad in [
            "10.0.0.0",
            "10.0.0.1",
            "10.0.0.255",
            "10.0.0.2/32",
            "10.1.0.2",
            "bad",
            "::1",
        ] {
            let json = serde_json::json!({"success": true, "client_ip": bad});
            assert!(parse_registration(json.to_string().as_bytes()).is_err());
        }
        assert!(parse_registration(br#"{"success":false,"client_ip":"10.0.0.4"}"#).is_err());
        assert!(parse_registration(br#"{"success":true}"#).is_err());
        assert!(parse_registration(b"not json").is_err());
    }

    #[test]
    fn legacy_key_is_reused_and_corrupt_keys_are_never_overwritten() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("routex-{}", rand::random::<u64>()));
        fs::create_dir(&dir)?;
        let path = dir.join("client.key");
        let bytes = [7u8; 32];
        let saved = format!("{}\r\n", STANDARD.encode(bytes));
        fs::write(&path, &saved)?;
        let expected = x25519::PublicKey::from(&x25519::StaticSecret::from(bytes));
        let (key, ip) = load_identity(&dir, |public| {
            assert!(public == STANDARD.encode(expected.as_bytes()));
            Ok(
                br#"{"success":true,"message":"already registered","client_ip":"10.0.0.3"}"#
                    .to_vec(),
            )
        })?;
        assert!(key == bytes && fs::read_to_string(&path)? == saved);
        let cached = load_identity(&dir, |_| panic!("unexpected registration"))?;
        assert!(cached == (key, ip));
        fs::write(&path, "broken")?;
        assert!(load_identity(&dir, |_| panic!("invalid identity")).is_err());
        assert!(fs::read_to_string(&path)? == "broken");
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn unreadable_cache_is_not_a_missing_assignment() {
        let directory = std::env::temp_dir();
        assert!(load_assignment(&directory, "key", |_| panic!("unexpected registration")).is_err());
    }

    #[test]
    fn missing_or_stale_assignment_registers_once_per_key() -> Result<()> {
        let file = std::env::temp_dir().join(format!("routex-test-{}.json", rand::random::<u64>()));
        let assigned = load_assignment(&file, "old", |key| {
            assert_eq!(key, "old");
            Ok(br#"{"success":true,"client_ip":"10.0.0.38"}"#.to_vec())
        })?;
        assert_eq!(assigned, Ipv4Addr::new(10, 0, 0, 38));
        assert_eq!(
            load_assignment(&file, "old", |_| panic!("unexpected registration"))?,
            assigned
        );
        assert!(load_assignment(&file, "new", |_| Ok(b"{}".to_vec())).is_err());
        let next = load_assignment(&file, "new", |_| {
            Ok(br#"{"success":true,"client_ip":"10.0.0.73"}"#.to_vec())
        })?;
        assert_eq!(next, Ipv4Addr::new(10, 0, 0, 73));
        fs::remove_file(file)?;
        Ok(())
    }
}
