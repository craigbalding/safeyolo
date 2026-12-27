//! Browser enrollment grants access to the Coord task surface only.
use super::*;

pub(crate) const COOKIE: &str = "__Secure-safeyolo-coord";
pub(crate) const LIFETIME: i64 = 12 * 60 * 60;

fn browser_store(data: &Path) -> Result<Connection, Error> {
    let db = open(data)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS browser_invites (
           hash TEXT PRIMARY KEY, expires INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS browser_sessions (
           id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE,
           paired INTEGER NOT NULL, expires INTEGER NOT NULL
         );",
    )?;
    Ok(db)
}

pub(crate) fn invite(data: &Path) -> Result<Zeroizing<String>, Error> {
    let invite = secret()?;
    let db = browser_store(data)?;
    let issued = now();
    db.execute("DELETE FROM browser_invites WHERE expires <= ?1", [issued])?;
    db.execute(
        "INSERT INTO browser_invites VALUES (?1, ?2)",
        params![digest(&invite), issued + INVITE_SECONDS],
    )?;
    Ok(invite)
}

pub(crate) fn exchange(data: &Path, invite: &str) -> Result<Option<Zeroizing<String>>, Error> {
    if !valid_secret(invite) {
        return Ok(None);
    }
    let mut db = browser_store(data)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let epoch = now();
    if tx.execute(
        "DELETE FROM browser_invites WHERE hash = ?1 AND expires > ?2",
        params![digest(invite), epoch],
    )? != 1
    {
        return Ok(None);
    }
    let session = secret()?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    tx.execute("DELETE FROM browser_sessions WHERE expires <= ?1", [epoch])?;
    tx.execute(
        "INSERT INTO browser_sessions VALUES (?1, ?2, ?3, ?4)",
        params![id, digest(&session), epoch, epoch + LIFETIME],
    )?;
    tx.commit()?;
    Ok(Some(session))
}

pub(crate) fn session_id(data: &Path, session: &str) -> Result<Option<String>, Error> {
    if !valid_secret(session) {
        return Ok(None);
    }
    Ok(browser_store(data)?
        .query_row(
            "SELECT id FROM browser_sessions WHERE hash = ?1 AND expires > ?2",
            params![digest(session), now()],
            |row| row.get(0),
        )
        .optional()?)
}

pub(crate) fn list(data: &Path) -> Result<Value, Error> {
    let db = browser_store(data)?;
    let mut statement = db.prepare(
        "SELECT id, paired, expires FROM browser_sessions WHERE expires > ?1 ORDER BY paired, id",
    )?;
    let sessions = statement
        .query_map([now()], |row| {
            Ok(
                json!({"id":row.get::<_, String>(0)?, "paired_at":row.get::<_, i64>(1)?,
            "expires_at":row.get::<_, i64>(2)?}),
            )
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"sessions": sessions}))
}

pub(crate) fn revoke(data: &Path, id: &str) -> Result<bool, Error> {
    Ok(browser_store(data)?.execute("DELETE FROM browser_sessions WHERE id = ?1", [id])? == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_use_expiry_scope_and_revocation() {
        let data = tempfile::tempdir().unwrap();
        let data = data.path();
        let native_invite = super::super::invite(data).unwrap();
        assert!(exchange(data, &native_invite).unwrap().is_none());

        let expired = invite(data).unwrap();
        browser_store(data)
            .unwrap()
            .execute(
                "UPDATE browser_invites SET expires=0 WHERE hash=?1",
                [digest(&expired)],
            )
            .unwrap();
        assert!(exchange(data, &expired).unwrap().is_none());

        let issued = invite(data).unwrap();
        let session = exchange(data, &issued).unwrap().unwrap();
        assert!(exchange(data, &issued).unwrap().is_none());
        assert!(session_id(data, &session).unwrap().is_some());
        assert!(!super::super::active(data, &session).unwrap());
        let listed = list(data).unwrap();
        let id = listed["sessions"][0]["id"].as_str().unwrap();
        assert!(revoke(data, id).unwrap());
        assert!(session_id(data, &session).unwrap().is_none());
    }
}
