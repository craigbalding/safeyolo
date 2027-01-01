//! Commander enrollment and short-lived sessions. Only hashes of bearer
//! material are retained on the host. The registered private key stays on-device.
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Error;
use crate::policy::snapshot::source_revision as digest;

const INVITE_SECONDS: i64 = 300;
const CHALLENGE_SECONDS: i64 = 60;
pub(super) const SESSION_SECONDS: i64 = 300;

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn secret() -> Result<Zeroizing<String>, Error> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| "Commander randomness unavailable")?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

fn open(data: &Path) -> Result<Connection, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(data)?;
    let path = data.join("commander-devices.sqlite3");
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)?;
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS invites (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, public_key BLOB NOT NULL UNIQUE, paired INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS challenges (hash TEXT PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS registrations (device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, token TEXT NOT NULL UNIQUE);",
    )?;
    Ok(db)
}

pub fn invite(data: &Path) -> Result<Zeroizing<String>, Error> {
    let invite = secret()?;
    let db = open(data)?;
    db.execute("DELETE FROM invites WHERE expires <= ?1", [now()])?;
    db.execute(
        "INSERT INTO invites VALUES (?1, ?2)",
        params![digest(&invite), now() + INVITE_SECONDS],
    )?;
    Ok(invite)
}

pub fn list(data: &Path) -> Result<Value, Error> {
    let db = open(data)?;
    let mut query = db.prepare("SELECT id, paired FROM devices ORDER BY paired, id")?;
    let devices = query
        .query_map([], |row| {
            Ok(json!({
                "device_id": row.get::<_, String>(0)?, "paired_at": row.get::<_, i64>(1)?
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"devices": devices}))
}

pub fn revoke(data: &Path, id: &str) -> Result<bool, Error> {
    Ok(open(data)?.execute("DELETE FROM devices WHERE id = ?1", [id])? == 1)
}

pub(crate) fn active(data: &Path, session: &str) -> Result<bool, Error> {
    if !valid_secret(session) {
        return Ok(false);
    }
    Ok(open(data)?
        .query_row(
            "SELECT 1 FROM sessions WHERE hash = ?1 AND expires > ?2",
            params![digest(session), now()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub(crate) fn registration(data: &Path, session: &str) -> Result<Option<Zeroizing<String>>, Error> {
    Ok(open(data)?
        .query_row(
            "SELECT registrations.token FROM registrations JOIN sessions USING (device)
         WHERE sessions.hash = ?1 AND sessions.expires > ?2",
            params![digest(session), now()],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(Zeroizing::new))
}

#[cfg(any(test, feature = "runtime-tests"))]
#[doc(hidden)]
pub fn registration_for_test(
    data: &Path,
    session: &str,
) -> Result<Option<Zeroizing<String>>, Error> {
    registration(data, session)
}

pub(crate) fn set_registration(
    data: &Path,
    session: &str,
    registration: Option<&str>,
) -> Result<(), Error> {
    let mut db = open(data)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id: String = tx.query_row(
        "SELECT device FROM sessions WHERE hash = ?1 AND expires > ?2",
        params![digest(session), now()],
        |row| row.get(0),
    )?;
    if let Some(registration) = registration {
        tx.execute(
            "INSERT INTO registrations VALUES (?1, ?2)
            ON CONFLICT(device) DO UPDATE SET token = excluded.token",
            params![id, registration],
        )?;
    } else {
        tx.execute("DELETE FROM registrations WHERE device = ?1", [id])?;
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn registrations(data: &Path) -> Result<Vec<Zeroizing<String>>, Error> {
    let db = open(data)?;
    let mut query = db.prepare("SELECT token FROM registrations ORDER BY device")?;
    Ok(query
        .query_map([], |row| row.get::<_, String>(0).map(Zeroizing::new))?
        .collect::<Result<Vec<_>, _>>()?)
}

fn valid_secret(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn text<'a>(body: &'a Value, field: &str) -> Result<&'a str, Error> {
    body[field]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("Missing Commander enrollment field".into())
}

pub(crate) fn exchange(
    data: &Path,
    instance: &str,
    action: &str,
    body: &Value,
) -> Result<Value, Error> {
    if text(body, "instance_id")? != instance {
        return Err("Commander instance mismatch".into());
    }
    let mut db = open(data)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let epoch = now();
    let result = match action {
        "pair" => {
            let invite = text(body, "invite")?;
            let public = URL_SAFE_NO_PAD.decode(text(body, "public_key")?)?;
            let proof = URL_SAFE_NO_PAD.decode(text(body, "signature")?)?;
            if !valid_secret(invite) || public.len() != 65 || proof.len() > 80 {
                return Err("Invalid Commander pairing request".into());
            }
            let message = format!("safeyolo-commander-pair/v1\n{instance}\n{invite}");
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &public)
                .verify(message.as_bytes(), &proof)
                .map_err(|_| "Invalid Commander pairing proof")?;
            if tx.execute(
                "DELETE FROM invites WHERE hash = ?1 AND expires > ?2",
                params![digest(invite), epoch],
            )? != 1
            {
                return Err("Commander pairing QR is expired or already used".into());
            }
            let id = format!("commander-{}", uuid::Uuid::new_v4().simple());
            tx.execute(
                "INSERT INTO devices VALUES (?1, ?2, ?3)",
                params![id, public, epoch],
            )?;
            json!({"device_id":id})
        }
        "challenge" => {
            let id = text(body, "device_id")?;
            let challenge = secret()?;
            tx.execute("DELETE FROM challenges WHERE expires <= ?1", [epoch])?;
            // At most a small number of in-flight challenges per device.
            if tx.execute(
                "INSERT INTO challenges SELECT ?1, id, ?3 FROM devices WHERE id = ?2
                 AND (SELECT COUNT(*) FROM challenges WHERE device = ?2) < 8",
                params![digest(&challenge), id, epoch + CHALLENGE_SECONDS],
            )? != 1
            {
                return Err("Commander challenge unavailable".into());
            }
            json!({"challenge":challenge.as_str()})
        }
        "session" => {
            let id = text(body, "device_id")?;
            let challenge = text(body, "challenge")?;
            let proof = URL_SAFE_NO_PAD.decode(text(body, "signature")?)?;
            if !valid_secret(challenge) || proof.len() > 80 {
                return Err("Invalid Commander session request".into());
            }
            let key: Vec<u8> = tx.query_row(
                "SELECT devices.public_key FROM devices JOIN challenges ON challenges.device = devices.id
                 WHERE devices.id = ?1 AND challenges.hash = ?2 AND challenges.expires > ?3",
                params![id, digest(challenge), epoch], |row| row.get(0),
            )?;
            let message = format!("safeyolo-commander-session/v1\n{instance}\n{id}\n{challenge}");
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, key)
                .verify(message.as_bytes(), &proof)
                .map_err(|_| "Invalid Commander session proof")?;
            tx.execute(
                "DELETE FROM challenges WHERE hash = ?1",
                [digest(challenge)],
            )?;
            tx.execute("DELETE FROM sessions WHERE expires <= ?1", [epoch])?;
            tx.execute("DELETE FROM sessions WHERE device = ?1 AND hash NOT IN
                (SELECT hash FROM sessions WHERE device = ?1 ORDER BY expires DESC, rowid DESC LIMIT 7)", [&id])?;
            let session = secret()?;
            tx.execute(
                "INSERT INTO sessions VALUES (?1, ?2, ?3)",
                params![digest(&session), id, epoch + SESSION_SECONDS],
            )?;
            json!({"session":session.as_str(),"expires_in":SESSION_SECONDS})
        }
        _ => return Err("Unknown Commander enrollment operation".into()),
    };
    tx.commit()?;
    Ok(result)
}

/// Only exact reviewed routes may reach the existing operator API.
pub(crate) fn allowed(method: &hyper::Method, path: &str) -> bool {
    if *method == hyper::Method::GET
        && matches!(
            path,
            "/admin/instance"
                | "/admin/agents"
                | "/admin/approvals"
                | "/admin/events"
                | "/admin/previews"
                | "/admin/commander-push"
        )
    {
        return true;
    }
    let valid_id = |id: &str| {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if *method == hyper::Method::POST
        && matches!(
            path,
            "/admin/previews" | "/admin/previews/open" | "/admin/commander-push"
        )
    {
        return true;
    }
    if let Some(id) = path.strip_prefix("/admin/approvals/") {
        return matches!(*method, hyper::Method::GET | hyper::Method::POST)
            && id.starts_with("apr-")
            && valid_id(id);
    }
    *method == hyper::Method::GET
        && path
            .strip_prefix("/admin/agents/")
            .and_then(|path| path.strip_suffix("/web"))
            .is_some_and(valid_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    #[test]
    fn one_use_pairing_and_revocation() {
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let signed =
            |message: &str| URL_SAFE_NO_PAD.encode(key.sign(&rng, message.as_bytes()).unwrap());
        let instance = "sy-test";
        let invite = invite(data).unwrap();
        let pair = json!({"instance_id":instance,"invite":invite.as_str(),
            "public_key":URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
            "signature":signed(&format!("safeyolo-commander-pair/v1\n{instance}\n{}", invite.as_str()))});
        assert!(exchange(data, "sy-other", "pair", &pair).is_err());
        let paired = exchange(data, instance, "pair", &pair).unwrap();
        let id = paired["device_id"].as_str().unwrap();
        assert!(exchange(data, instance, "pair", &pair).is_err());

        let challenge = exchange(
            data,
            instance,
            "challenge",
            &json!({"instance_id":instance,"device_id":id}),
        )
        .unwrap();
        let nonce = challenge["challenge"].as_str().unwrap();
        let body = json!({"instance_id":instance,"device_id":id,"challenge":nonce,
            "signature":signed(&format!("safeyolo-commander-session/v1\n{instance}\n{id}\n{nonce}"))});
        let mut bad = body.clone();
        bad["signature"] = json!(signed("another challenge"));
        assert!(exchange(data, instance, "session", &bad).is_err());
        let session = exchange(data, instance, "session", &body).unwrap();
        let session = session["session"].as_str().unwrap();
        assert!(active(data, session).unwrap());
        assert!(exchange(data, instance, "session", &body).is_err());
        set_registration(data, session, Some("registration-token")).unwrap();
        assert_eq!(registrations(data).unwrap().len(), 1);
        assert!(revoke(data, id).unwrap());
        assert!(!active(data, session).unwrap());
        assert!(registrations(data).unwrap().is_empty());
        assert!(
            exchange(
                data,
                instance,
                "challenge",
                &json!({"instance_id":instance,"device_id":id})
            )
            .is_err()
        );
    }

    #[test]
    fn proofs_and_expiry_do_not_widen_device_authority() {
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let signed =
            |message: &str| URL_SAFE_NO_PAD.encode(key.sign(&rng, message.as_bytes()).unwrap());
        let instance = "sy-test";
        let invite = invite(data).unwrap();
        let mut pair = json!({"instance_id":instance,"invite":invite.as_str(),
            "public_key":URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
            "signature":signed("a different invite")});
        assert!(exchange(data, instance, "pair", &pair).is_err());
        pair["signature"] = json!(signed(&format!(
            "safeyolo-commander-pair/v1\n{instance}\n{}",
            invite.as_str()
        )));
        let db = open(data).unwrap();
        let expires: i64 = db
            .query_row("SELECT expires FROM invites", [], |row| row.get(0))
            .unwrap();
        assert!((now()..=now() + INVITE_SECONDS).contains(&expires));
        db.execute("UPDATE invites SET expires = ?1", [now()])
            .unwrap();
        assert!(exchange(data, instance, "pair", &pair).is_err());
        db.execute("UPDATE invites SET expires = ?1", [now() + INVITE_SECONDS])
            .unwrap();
        let paired = exchange(data, instance, "pair", &pair).unwrap();
        let id = paired["device_id"].as_str().unwrap();
        assert_eq!(list(data).unwrap()["devices"][0]["device_id"], id);
        let challenge = exchange(
            data,
            instance,
            "challenge",
            &json!({"instance_id":instance,"device_id":id}),
        )
        .unwrap();
        let nonce = challenge["challenge"].as_str().unwrap();
        let session_body = json!({"instance_id":instance,"device_id":id,"challenge":nonce,
            "signature":signed(&format!("safeyolo-commander-session/v1\n{instance}\n{id}\n{nonce}"))});
        db.execute("UPDATE challenges SET expires = ?1", [now()])
            .unwrap();
        assert!(exchange(data, instance, "session", &session_body).is_err());
        db.execute(
            "UPDATE challenges SET expires = ?1",
            [now() + CHALLENGE_SECONDS],
        )
        .unwrap();
        let response = exchange(data, instance, "session", &session_body).unwrap();
        let session = response["session"].as_str().unwrap();
        assert_eq!(response["expires_in"], SESSION_SECONDS);
        assert!(active(data, session).unwrap());
        set_registration(data, session, Some("device-registration")).unwrap();
        db.execute("UPDATE sessions SET expires = ?1", [now()])
            .unwrap();
        assert!(!active(data, session).unwrap());
        assert!(registration(data, session).unwrap().is_none());
        assert!(set_registration(data, session, Some("replacement")).is_err());
        assert!(revoke(data, id).unwrap());
        assert!(
            list(data).unwrap()["devices"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(registrations(data).unwrap().is_empty());
    }

    #[test]
    fn device_scope_excludes_host_admin_routes_and_unbounded_preview_start() {
        use hyper::Method;
        assert!(allowed(&Method::GET, "/admin/agents"));
        assert!(allowed(&Method::POST, "/admin/approvals/apr-example"));
        assert!(allowed(&Method::POST, "/admin/previews/open"));
        for path in [
            "/admin/agents/alice/desktop/present",
            "/admin/agents/alice/web",
            "/admin/policy",
            "/admin/credentials",
            "/admin/approvals/apr-example;extra",
            "/admin/expiring-access",
            "/admin/capture",
            "/admin/traffic/follow",
        ] {
            assert!(!allowed(&Method::POST, path), "{path}");
        }
    }
}
