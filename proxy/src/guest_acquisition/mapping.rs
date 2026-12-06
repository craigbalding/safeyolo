use crate::Error;
pub const ID_COUNT: u32 = 65536;
pub const ARCHIVE_BASE: u32 = 100000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub host_uid: u32,
    pub host_gid: u32,
    pub uid_base: u32,
    pub gid_base: u32,
}

impl Mapping {
    #[cfg(unix)]
    pub fn for_bases(uid_base: u32, gid_base: u32) -> Self {
        Self {
            uid_base,
            gid_base,
            host_uid: unsafe { libc::getuid() },
            host_gid: unsafe { libc::getgid() },
        }
    }
    pub fn validate(self) -> Result<Self, Error> {
        if self.host_uid == 0 {
            return Err(
                "Linux agent mappings require an ordinary host account, not host root".into(),
            );
        }
        for (base, host) in [
            (self.uid_base, self.host_uid),
            (self.gid_base, self.host_gid),
        ] {
            if base == 0 || base.checked_add(ID_COUNT).is_none() {
                return Err("subordinate ID range must fit 65536 IDs below 4294967295".into());
            }
            if (base..base + ID_COUNT).contains(&host) {
                return Err(
                    "host account ID overlaps the selected subordinate range; use an unused range"
                        .into(),
                );
            }
        }
        Ok(self)
    }

    pub fn entries(base: u32, operator: u32) -> [(u32, u32, u32); 3] {
        [
            (0, base, 1000),
            (1000, operator, 1),
            (1001, base + 1001, 64535),
        ]
    }

    pub fn tree_name(self, digest: &str) -> String {
        format!(
            "{digest}-uid{}-gid{}-user{}-group{}",
            self.uid_base, self.gid_base, self.host_uid, self.host_gid
        )
    }
}
