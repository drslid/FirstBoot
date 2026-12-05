//! Every third-party download of steps 09 to 13, pinned by version and sha256 (plan 4.1, safety rule 5).
//!
//! FirstBoot never installs "latest". A version enters this table only after FirstBoot's tests ran with it.
//! How each value was obtained (5 December 2026):
//!
//! * Blocky 0.38.0: the release asset digests shown by the GitHub API (`digest` of each asset) and the release's own
//!   `blocky_checksums.txt` agree; the Linux x86_64 and arm64 archives were downloaded and hashed again.
//! * Kiri 0.3.0 (`kiri-lite` packages): `SHA256SUMS` of the GitHub release, checked against the GitHub asset digest
//!   and against a download of the amd64 package (`sha256sum`).
//! * Docker CLI 29.10.1 (static archive from download.docker.com, only `docker/docker` is extracted): Docker publishes
//!   no checksum file for the static archives, so the value is the sha256 of a download over TLS, taken twice.
//! * Docker Compose 5.8.0 (the version Kiri 0.3.0 ships): the GitHub asset digest, checked against a download.
//! * Docker's apt signing key (fingerprint 9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C 0EBF CD88): the sha256 of
//!   `https://download.docker.com/linux/ubuntu/gpg`; the fingerprint was read with `gpg --show-keys`.
//! * Test images (`hello-world`, `busybox`): the index digest printed by `docker pull`.
//!
//! To update a row: download the new asset, compare it with the digest the publisher shows, run the conformance
//! check (step 11) or the live tests, then change version and hashes together.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// Parses the output of `uname -m`.
    pub fn parse(machine: &str) -> Option<Arch> {
        match machine.trim() {
            "x86_64" | "amd64" => Some(Arch::X86_64),
            "aarch64" | "arm64" => Some(Arch::Aarch64),
            _ => None,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        })
    }
}

pub struct Asset {
    pub arch: Arch,
    /// `{version}` is replaced by the component's version.
    pub url: &'static str,
    pub sha256: &'static str,
}

pub struct Component {
    pub name: &'static str,
    pub version: &'static str,
    pub assets: &'static [Asset],
}

/// A download that was looked up for one machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub url: String,
    pub sha256: &'static str,
    pub file_name: String,
}

impl Component {
    pub fn pinned(&self, arch: Arch) -> Option<Pinned> {
        let a = self.assets.iter().find(|a| a.arch == arch)?;
        let url = a.url.replace("{version}", self.version);
        let file_name = url.rsplit('/').next().unwrap_or(self.name).to_string();
        Some(Pinned {
            url,
            sha256: a.sha256,
            file_name,
        })
    }
}

pub const BLOCKY: Component = Component {
    name: "blocky",
    version: "0.38.0",
    assets: &[
        Asset {
            arch: Arch::X86_64,
            url: "https://github.com/0xERR0R/blocky/releases/download/v{version}/blocky_v{version}_Linux_x86_64.tar.gz",
            sha256: "22811303e06de7b6ae8f4144e7016cfcd2a22e2248aa5c03cc288f702d369536",
        },
        Asset {
            arch: Arch::Aarch64,
            url: "https://github.com/0xERR0R/blocky/releases/download/v{version}/blocky_v{version}_Linux_arm64.tar.gz",
            sha256: "15fe80c1fd4136efa7a5066787720bd0a4d170465a7d15be0d7cde30ace11fd2",
        },
    ],
};

pub const KIRI_LITE: Component = Component {
    name: "kiri-lite",
    version: "0.3.0",
    assets: &[
        Asset {
            arch: Arch::X86_64,
            url: "https://github.com/libracoder/kiri/releases/download/v{version}/kiri-lite_{version}_amd64.deb",
            sha256: "fe65b5fedbe368a5c050054e40f1186c51f4f39f2ca6ddec570d9abfb81d664e",
        },
        Asset {
            arch: Arch::Aarch64,
            url: "https://github.com/libracoder/kiri/releases/download/v{version}/kiri-lite_{version}_arm64.deb",
            sha256: "1154441a89ab6b882fa81f00016d5b88385c8e1787d13930e381a7d143bdb3cb",
        },
    ],
};

pub const DOCKER_CLI: Component = Component {
    name: "docker-cli",
    version: "29.10.1",
    assets: &[
        Asset {
            arch: Arch::X86_64,
            url: "https://download.docker.com/linux/static/stable/x86_64/docker-{version}.tgz",
            sha256: "061642059fa7f2ed9b2f04a327a951cff4249585cf04b2661c2a6539197c9962",
        },
        Asset {
            arch: Arch::Aarch64,
            url: "https://download.docker.com/linux/static/stable/aarch64/docker-{version}.tgz",
            sha256: "a38c8a9ef6d17bce07499bfd3a3688542274769dc3b4f75c06ea2705fe65053e",
        },
    ],
};

pub const DOCKER_COMPOSE: Component = Component {
    name: "docker-compose",
    version: "5.8.0",
    assets: &[
        Asset {
            arch: Arch::X86_64,
            url: "https://github.com/docker/compose/releases/download/v{version}/docker-compose-linux-x86_64",
            sha256: "b8840f5008c447f41fce0a57ae3adeab42c89b1eb6e6012524bcabbfb4ffbaf6",
        },
        Asset {
            arch: Arch::Aarch64,
            url: "https://github.com/docker/compose/releases/download/v{version}/docker-compose-linux-aarch64",
            sha256: "1a9c918b2fb49b9c87f0018c64b5abd0d30715155e98dc939779fbaee6c414d3",
        },
    ],
};

/// The signing key of Docker's apt repository (the fallback engine). Same file for every architecture.
pub const DOCKER_APT_KEY_URL: &str = "https://download.docker.com/linux/{distro}/gpg";
pub const DOCKER_APT_KEY_SHA256: &str =
    "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570";

/// Small images for the conformance check, pinned by digest.
pub const IMAGE_HELLO: &str =
    "hello-world@sha256:1e4c05b897a751332ce85c7e9449da2d93514ea2dea6dbb0e2753c9e949b2bfa";
pub const IMAGE_BUSYBOX: &str =
    "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_asset_has_a_well_formed_pin() {
        for c in [&BLOCKY, &KIRI_LITE, &DOCKER_CLI, &DOCKER_COMPOSE] {
            for arch in [Arch::X86_64, Arch::Aarch64] {
                let p = c
                    .pinned(arch)
                    .unwrap_or_else(|| panic!("{} has no {arch} asset", c.name));
                assert_eq!(p.sha256.len(), 64, "{}", c.name);
                assert!(
                    p.sha256
                        .chars()
                        .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()),
                    "{}",
                    c.name
                );
                assert!(
                    p.url.starts_with("https://") && !p.url.contains("{version}"),
                    "{}",
                    p.url
                );
                assert!(
                    p.url.contains(c.version) || c.name == "docker-compose",
                    "{}",
                    p.url
                );
            }
        }
        assert_eq!(DOCKER_APT_KEY_SHA256.len(), 64);
    }

    #[test]
    fn machines_are_recognised() {
        assert_eq!(Arch::parse("x86_64\n"), Some(Arch::X86_64));
        assert_eq!(Arch::parse("arm64"), Some(Arch::Aarch64));
        assert_eq!(Arch::parse("riscv64"), None);
    }
}
