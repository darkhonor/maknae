use crate::{
    change_number, without_git, AgentSide, Forge, ForgeCredentialKind, ForgeReach, LinkPath,
    Minting, Sigil,
};

pub(crate) struct Gitea;

pub(crate) static GITEA: Gitea = Gitea;

impl Forge for Gitea {
    fn link_path<'p>(&self, path: &'p str) -> LinkPath<'p> {
        let mut segments = path.split('/');
        let (Some(owner), Some(repo)) = (segments.next(), segments.next()) else {
            return LinkPath::NoRepository;
        };
        let change = match (segments.next(), segments.next()) {
            (Some("pulls"), Some(n)) => change_number(n),
            _ => None,
        };
        LinkPath::Repository {
            base: &path[..owner.len() + 1 + without_git(repo).len()],
            change,
        }
    }

    fn names_a_repository(&self, base: &str) -> bool {
        maknae_proto::repository_path_is_acceptable(base) && {
            let mut segments = base.split('/');
            segments
                .next()
                .is_some_and(|owner| !reserved_first_segment(owner))
                && segments.count() == 1
        }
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
    use crate::{forge, ForgeProvider, GithubKind, GitlabKind};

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
        let bound = f.link_path("explore/repos");
        if let LinkPath::Repository { base, .. } = bound {
            assert!(!f.names_a_repository(base));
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
        let kinds = [
            ForgeCredentialKind::Github(GithubKind::AppInstallation),
            ForgeCredentialKind::Github(GithubKind::MachineUser),
            ForgeCredentialKind::Gitlab(GitlabKind::ProjectToken),
            ForgeCredentialKind::Gitlab(GitlabKind::BotToken),
        ];
        for p in [ForgeProvider::Gitea, ForgeProvider::Forgejo] {
            let f = forge(p);
            assert!(f.reach().is_none());
            assert!(!crate::observes_reach(p));
            for k in kinds {
                assert_eq!(f.agent_side(k), AgentSide::NotThisForge, "{k:?}");
                assert_eq!(f.minting(k), Minting::NotThisForge, "{k:?}");
            }
        }
    }
}
