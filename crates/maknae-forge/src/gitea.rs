use crate::{AgentSide, Forge, ForgeCredentialKind, ForgeReach, LinkPath, Minting, Sigil};

pub(crate) struct Gitea;

pub(crate) static GITEA: Gitea = Gitea;

impl Forge for Gitea {
    fn link_path<'p>(&self, path: &'p str) -> LinkPath<'p> {
        crate::two_segment_link(path, "pulls")
    }

    fn names_a_repository(&self, base: &str) -> bool {
        crate::two_segment_repository(base, reserved_first_segment)
    }

    fn shorthand(&self, sigil: Sigil) -> Option<bool> {
        match sigil {
            Sigil::Hash => Some(false),
            Sigil::Bang => None,
        }
    }

    fn reach(&self) -> Option<&dyn ForgeReach> {
        None
    }

    fn agent_side(&self, kind: ForgeCredentialKind) -> AgentSide {
        match kind {
            ForgeCredentialKind::Github(_) | ForgeCredentialKind::Gitlab(_) => {
                AgentSide::NotThisForge
            }
        }
    }

    fn minting(&self, kind: ForgeCredentialKind) -> Minting {
        match kind {
            ForgeCredentialKind::Github(_) | ForgeCredentialKind::Gitlab(_) => {
                Minting::NotThisForge
            }
        }
    }
}

/// Gitea v28.4.0 and Forgejo v17.0.2 `models/user/user.go` `reservedUsernames` ∪ `reservedUserPatterns`.
const GITEA_RESERVED: [&str; 35] = [
    ".",
    "..",
    "-",
    ".well-known",
    "api",
    "metrics",
    "v2",
    "assets",
    "attachments",
    "avatar",
    "avatars",
    "repo-avatars",
    "captcha",
    "login",
    "org",
    "repo",
    "user",
    "admin",
    "explore",
    "issues",
    "pulls",
    "milestones",
    "notifications",
    "report_abuse",
    "favicon.ico",
    "manifest.json",
    "robots.txt",
    "sitemap.xml",
    "ssh_info",
    "swagger.v1.json",
    "openapi3.v1.json",
    "ghost",
    "gitea-actions",
    "forgejo-actions",
    "actor",
];

const GITEA_RESERVED_SUFFIXES: [&str; 5] = [".keys", ".gpg", ".rss", ".atom", ".png"];

pub fn reserved_first_segment(segment: &str) -> bool {
    GITEA_RESERVED
        .iter()
        .any(|r| r.eq_ignore_ascii_case(segment))
        || GITEA_RESERVED_SUFFIXES.iter().any(|s| {
            segment.len() >= s.len()
                && segment.as_bytes()[segment.len() - s.len()..].eq_ignore_ascii_case(s.as_bytes())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{forge, CredentialForge, ForgeProvider};

    #[test]
    fn a_gitea_pull_link_binds_the_change() {
        let f = forge(ForgeProvider::Gitea);
        assert_eq!(
            f.link_path("alice/infra/pulls/12"),
            LinkPath::Repository {
                base: "alice/infra",
                change: Some(12)
            }
        );
        assert_eq!(
            forge(ForgeProvider::Forgejo).link_path("alice/infra/pulls/12"),
            f.link_path("alice/infra/pulls/12")
        );
        let none = LinkPath::Repository {
            base: "alice/infra",
            change: None,
        };
        assert_eq!(f.link_path("alice/infra/pulls/0"), none);
        assert_eq!(f.link_path("alice/infra/pull/12"), none);
        assert_eq!(f.link_path("alice/infra/issues/12"), none);
        assert_eq!(f.link_path("alice"), LinkPath::NoRepository);
        assert_eq!(f.link_path("alice/infra/pulls/"), none);
        assert_eq!(f.link_path("alice/infra/pulls/abc"), none);
        assert_eq!(f.link_path("alice/infra/"), none);
        let three = LinkPath::Repository {
            base: "alice/infra",
            change: Some(3),
        };
        assert_eq!(f.link_path("alice/infra.git/pulls/3"), three);
        assert_eq!(
            f.link_path("alice/infra/pulls/12/files"),
            LinkPath::Repository {
                base: "alice/infra",
                change: Some(12)
            }
        );
    }

    #[test]
    fn a_gitea_repository_link_binds_the_repository_only() {
        let f = forge(ForgeProvider::Gitea);
        let none = LinkPath::Repository {
            base: "alice/infra",
            change: None,
        };
        assert_eq!(f.link_path("alice/infra/src/branch/main/README.md"), none);
        assert_eq!(f.link_path("alice/infra.git"), none);
        assert_eq!(f.link_path("alice/infra"), none);
    }

    #[test]
    fn a_gitea_reserved_first_segment_never_binds() {
        let f = forge(ForgeProvider::Gitea);
        let mut all: Vec<String> = ["explore", "user", "admin", "api"]
            .into_iter()
            .map(String::from)
            .chain(GITEA_RESERVED.iter().map(|s| s.to_string()))
            .collect();
        all.extend(GITEA_RESERVED_SUFFIXES.iter().map(|s| format!("alice{s}")));
        all.push("ALICE.KEYS".into());
        all.push("EXPLORE".into());
        for seg in all {
            assert!(!f.names_a_repository(&format!("{seg}/x")), "{seg}");
            assert!(reserved_first_segment(&seg), "{seg}");
        }
        match f.link_path("explore/repos") {
            LinkPath::Repository { base, .. } => assert!(!f.names_a_repository(base)),
            LinkPath::NoRepository | LinkPath::AmbiguousRoute => {}
        }
        for s in GITEA_RESERVED_SUFFIXES {
            assert!(reserved_first_segment(s), "{s}");
        }
        assert!(f.names_a_repository("alice/infra"));
        assert!(!f.names_a_repository("alice/infra/x"));
        assert!(!f.names_a_repository("alice"));
        assert!(!reserved_first_segment("keys"));
        assert!(!reserved_first_segment("alice.keys.d"));
        assert!(!reserved_first_segment("alice"));
        assert!(!reserved_first_segment(""));
    }

    #[test]
    fn gitea_shorthand_hash_is_the_repository_only() {
        for p in [ForgeProvider::Gitea, ForgeProvider::Forgejo] {
            assert_eq!(forge(p).shorthand(Sigil::Hash), Some(false));
            assert_eq!(forge(p).shorthand(Sigil::Bang), None);
        }
    }

    #[test]
    fn gitea_observes_no_reach_and_mints_nothing() {
        for p in [ForgeProvider::Gitea, ForgeProvider::Forgejo] {
            let f = forge(p);
            assert!(f.reach().is_none());
            assert!(!crate::observes_reach(p));
            for k in crate::tests::KINDS.iter().filter_map(|k| k.forge()) {
                assert_eq!(f.agent_side(k), AgentSide::NotThisForge, "{k:?}");
                assert_eq!(f.minting(k), Minting::NotThisForge, "{k:?}");
            }
        }
    }
}
