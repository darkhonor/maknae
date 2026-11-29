use maknae_config::{personal_forge, AuthorizedForge, ForgeKind, ForgeSet};
use maknae_proto::{Binding, BindingRequest, GitBinding, PersonalForge};

pub(crate) const AGENT_SCOPE: &str = "session.new: an agent's bindings come from its task";

pub(crate) struct Scope {
    pub bindings: Vec<Binding>,
    pub forges: Vec<PersonalForge>,
}

pub(crate) enum Matched<'a> {
    One(&'a AuthorizedForge),
    None,
    Ambiguous,
}

fn on_host<'a>(
    server: &str,
    forges: impl Iterator<Item = &'a AuthorizedForge>,
) -> Option<Matched<'a>> {
    let mut hits = forges.filter(|f| f.kind == ForgeKind::Git && f.host == server);
    match (hits.next(), hits.next()) {
        (None, _) => None,
        (Some(one), None) => Some(Matched::One(one)),
        (Some(_), Some(_)) => Some(Matched::Ambiguous),
    }
}

pub(crate) fn match_forge<'a>(
    server: &str,
    site: &'a ForgeSet,
    personal: &'a [AuthorizedForge],
) -> Matched<'a> {
    on_host(server, site.iter())
        .or_else(|| on_host(server, personal.iter()))
        .unwrap_or(Matched::None)
}

pub(crate) fn validate(
    asked_bindings: &[BindingRequest],
    asked_forges: &[PersonalForge],
    site: &ForgeSet,
) -> Result<Scope, String> {
    let mut personal: Vec<AuthorizedForge> = Vec::with_capacity(asked_forges.len());
    for (i, f) in asked_forges.iter().enumerate() {
        let forge = personal_forge(&f.name, &f.kind, &f.host, &f.provider)
            .map_err(|e| format!("session.new: personal forge {i}: {e}"))?;
        if personal.iter().any(|p| p.name == forge.name) {
            return Err(format!(
                "session.new: personal forge name '{}' is listed more than once",
                forge.name
            ));
        }
        personal.push(forge);
    }
    let mut bindings: Vec<Binding> = Vec::with_capacity(asked_bindings.len());
    for (i, request) in asked_bindings.iter().enumerate() {
        let BindingRequest::Git(git) = request;
        let forge = match match_forge(&git.server, site, &personal) {
            Matched::One(forge) => forge,
            Matched::None => {
                return Err(format!(
                    "session.new: binding {i}: server {} is not the host of a git forge",
                    git.server
                ))
            }
            Matched::Ambiguous => {
                return Err(format!(
                    "session.new: binding {i}: server {} is ambiguous: more than one forge has that host",
                    git.server
                ))
            }
        };
        if !maknae_forge::forge(forge.provider).names_a_repository(&git.base) {
            return Err(format!(
                "session.new: binding {i}: {} is not a repository on {}",
                git.base,
                forge.provider.as_str()
            ));
        }
        if git.change.is_some() {
            return Err(format!(
                "session.new: binding {i}: a conversation binding names no change"
            ));
        }
        let binding = Binding::Git(GitBinding {
            server: git.server.clone(),
            base: git.base.clone(),
            head: None,
            change: None,
        });
        if bindings.contains(&binding) {
            return Err(format!("session.new: binding {i}: a duplicate binding"));
        }
        bindings.push(binding);
    }
    let forges = personal
        .iter()
        .map(|f| PersonalForge {
            name: f.name.clone(),
            kind: f.kind.as_str().to_owned(),
            host: f.host.clone(),
            provider: f.provider.as_str().to_owned(),
        })
        .collect();
    Ok(Scope { bindings, forges })
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::GitRef;

    const HOST: &str = "sentinel-768.forge";

    fn site(provider: &str) -> ForgeSet {
        maknae_config::forges_from_section(Some(
            &maknae_config::load_str(&format!(
                "- {{ name: sentinel-768-site, kind: git, host: {HOST}, provider: {provider} }}\n"
            ))
            .unwrap(),
        ))
        .unwrap()
    }

    fn site_pair() -> ForgeSet {
        maknae_config::forges_from_section(Some(
            &maknae_config::load_str(&format!(
                "- {{ name: sentinel-768-a, kind: git, host: {HOST}, provider: github }}\n\
                 - {{ name: sentinel-768-b, kind: git, host: {HOST}, provider: gitlab }}\n"
            ))
            .unwrap(),
        ))
        .unwrap()
    }

    fn personal(name: &str, host: &str, provider: &str) -> PersonalForge {
        PersonalForge {
            name: name.into(),
            kind: "git".into(),
            host: host.into(),
            provider: provider.into(),
        }
    }

    fn ask(server: &str, base: &str, change: Option<u64>) -> BindingRequest {
        BindingRequest::Git(GitRef {
            server: server.into(),
            base: base.into(),
            change,
        })
    }

    fn refused(bindings: &[BindingRequest], forges: &[PersonalForge], site: &ForgeSet) -> String {
        match validate(bindings, forges, site) {
            Err(why) => why,
            Ok(_) => panic!("expected a refusal"),
        }
    }

    #[test]
    fn a_site_binding_is_kept_as_a_bare_git_binding() {
        let scope = validate(&[ask(HOST, "o/r", None)], &[], &site("github")).unwrap();
        assert_eq!(
            scope.bindings,
            vec![Binding::Git(GitBinding {
                server: HOST.into(),
                base: "o/r".into(),
                head: None,
                change: None,
            })]
        );
        assert!(scope.forges.is_empty());
    }

    #[test]
    fn a_personal_only_forge_binds_and_is_stored_normalized() {
        let scope = validate(
            &[ask(HOST, "o/r", None)],
            &[personal("sentinel-768-p", &HOST.to_uppercase(), "gitea")],
            &ForgeSet::empty(),
        )
        .unwrap();
        assert_eq!(scope.bindings.len(), 1);
        assert_eq!(
            scope.forges,
            vec![personal("sentinel-768-p", HOST, "gitea")]
        );
    }

    #[test]
    fn a_site_host_listed_personally_matches_the_site_entry() {
        let forges = [personal("sentinel-768-p", HOST, "gitea")];
        assert!(validate(&[ask(HOST, "g/sub/p", None)], &forges, &site("github")).is_err());
        let why = refused(&[ask(HOST, "g/sub/p", None)], &forges, &site("github"));
        assert_eq!(
            why,
            "session.new: binding 0: g/sub/p is not a repository on github"
        );
        assert!(validate(&[ask(HOST, "o/r", None)], &forges, &site("github")).is_ok());
    }

    #[test]
    fn two_personal_forges_on_one_host_are_ambiguous() {
        let forges = [
            personal("sentinel-768-a", HOST, "gitea"),
            personal("sentinel-768-b", HOST, "forgejo"),
        ];
        assert_eq!(
            refused(&[ask(HOST, "o/r", None)], &forges, &ForgeSet::empty()),
            format!(
                "session.new: binding 0: server {HOST} is ambiguous: more than one forge has that host"
            )
        );
    }

    #[test]
    fn two_site_forges_on_one_host_are_ambiguous() {
        assert_eq!(
            refused(&[ask(HOST, "o/r", None)], &[], &site_pair()),
            format!(
                "session.new: binding 0: server {HOST} is ambiguous: more than one forge has that host"
            )
        );
    }

    #[test]
    fn an_invalid_personal_forge_names_its_index() {
        let why = refused(
            &[],
            &[
                personal("sentinel-768-ok", HOST, "gitea"),
                personal("sentinel-768-bad", HOST, "svn"),
            ],
            &ForgeSet::empty(),
        );
        assert!(why.starts_with("session.new: personal forge 1: "), "{why}");
        assert!(why.contains("forge.provider"), "{why}");
    }

    #[test]
    fn a_personal_forge_name_listed_twice_is_refused() {
        assert_eq!(
            refused(
                &[],
                &[
                    personal("sentinel-768-dup", HOST, "gitea"),
                    personal("sentinel-768-dup", "other-768.forge", "gitea"),
                ],
                &ForgeSet::empty()
            ),
            "session.new: personal forge name 'sentinel-768-dup' is listed more than once"
        );
    }

    #[test]
    fn a_server_that_is_no_forge_host_is_refused() {
        assert_eq!(
            refused(
                &[ask("nowhere-768.forge", "o/r", None)],
                &[],
                &site("github")
            ),
            "session.new: binding 0: server nowhere-768.forge is not the host of a git forge"
        );
        assert_eq!(
            refused(&[ask(HOST, "o/r", None)], &[], &ForgeSet::empty()),
            format!("session.new: binding 0: server {HOST} is not the host of a git forge")
        );
    }

    #[test]
    fn a_base_the_provider_does_not_accept_is_refused() {
        assert_eq!(
            refused(&[ask(HOST, "o", None)], &[], &site("gitlab")),
            "session.new: binding 0: o is not a repository on gitlab"
        );
    }

    #[test]
    fn a_binding_that_names_a_change_is_refused() {
        assert_eq!(
            refused(&[ask(HOST, "o/r", Some(7))], &[], &site("github")),
            "session.new: binding 0: a conversation binding names no change"
        );
    }

    #[test]
    fn an_exact_duplicate_is_refused_and_a_different_base_is_not() {
        assert_eq!(
            refused(
                &[
                    ask(HOST, "o/r", None),
                    ask(HOST, "o/s", None),
                    ask(HOST, "o/r", None)
                ],
                &[],
                &site("github")
            ),
            "session.new: binding 2: a duplicate binding"
        );
    }

    #[test]
    fn a_non_git_kind_is_refused_by_the_forge_parser() {
        let mut bad = personal("sentinel-768-k", HOST, "gitea");
        bad.kind = "svn".into();
        let why = refused(&[], &[bad], &ForgeSet::empty());
        assert!(why.starts_with("session.new: personal forge 0: "), "{why}");
    }

    #[test]
    fn the_agent_refusal_text_is_pinned() {
        assert_eq!(
            AGENT_SCOPE,
            "session.new: an agent's bindings come from its task"
        );
    }
}
