use crate::agent_session::unbound;
use crate::tasking::text::unbound_line;
use maknae_agent::hints::{choose, hostname, Forge, RemoteUrl, Remotes};
use maknae_agent::plane::OpenScope;
use maknae_config::ForgeSet;
use maknae_loop::workdir::Unreadable;
use maknae_proto::{Binding, PersonalForge};
use std::path::Path;

pub(crate) struct Built {
    pub scope: OpenScope,
    pub notes: Vec<String>,
}

pub(crate) fn build(
    sensitive: Vec<String>,
    remotes: Result<Option<Vec<RemoteUrl>>, Unreadable>,
    site: Option<Vec<Forge>>,
    personal: &ForgeSet,
    cwd: &Path,
) -> Result<Built, String> {
    let mut notes = Vec::new();
    let remotes = match remotes {
        Ok(found) => found.unwrap_or_default(),
        Err(_) => {
            notes.push(crate::agent_session::CHECKOUT_UNREADABLE.to_owned());
            Vec::new()
        }
    };
    let mut forges: Vec<Forge> = Vec::new();
    let mut sent: Vec<PersonalForge> = Vec::new();
    match &site {
        Some(site) => forges.extend(site.iter().cloned()),
        None => notes.push(
            "the site's forge list is unavailable (no forge list): only your personal forges bind"
                .to_owned(),
        ),
    }
    for f in personal.iter() {
        if site
            .as_deref()
            .is_some_and(|s| s.iter().any(|s| hostname(&s.host) == hostname(&f.host)))
        {
            continue;
        }
        forges.push(Forge {
            host: f.host.clone(),
            provider: f.provider,
        });
        sent.push(PersonalForge {
            name: f.name.clone(),
            kind: f.kind.as_str().to_owned(),
            host: f.host.clone(),
            provider: f.provider.as_str().to_owned(),
        });
    }
    let chosen = choose(&[&Remotes(remotes)], "", Some(&forges), None, None);
    notes.extend(
        chosen
            .unbound
            .into_iter()
            .map(|u| unbound_line(&unbound(u))),
    );
    let scope = OpenScope {
        sensitive,
        bindings: chosen.bindings,
        forges: sent,
    };
    let size = maknae_proto::encode_request(&maknae_proto::Request {
        protocol_version: maknae_proto::PROTOCOL_VERSION,
        task: None,
        verb: maknae_proto::Verb::SessionNew {
            cwd: cwd.to_string_lossy().into_owned(),
            sensitive: scope.sensitive.clone(),
            bindings: scope.bindings.clone(),
            forges: scope.forges.clone(),
        },
    })
    .map_err(|e| format!("the conversation's scope cannot be encoded: {e}"))?
    .len();
    let max = maknae_proto::ATTEMPT_REQUEST_MAX;
    if size > max {
        return Err(format!(
            "the conversation's scope is too large to send ({size} bytes; the limit is {max}): ~/.maknae/sensitive.yaml, ~/.maknae/forges.yaml and the checkout's remotes"
        ));
    }
    Ok(Built { scope, notes })
}

pub(crate) fn echo(opened: &[Binding]) -> Vec<String> {
    opened
        .iter()
        .map(|Binding::Git(g)| format!("bound: {}/{}", g.server, g.base))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_agent::hints::git_config_remotes;
    use maknae_config::ForgeProvider;
    use maknae_proto::{BindingRequest, GitBinding, GitRef};

    fn remotes(urls: &[&str]) -> Result<Option<Vec<RemoteUrl>>, Unreadable> {
        let text: String = urls
            .iter()
            .enumerate()
            .map(|(n, u)| format!("[remote \"r{n}\"]\n\turl = {u}\n"))
            .collect();
        Ok(Some(git_config_remotes(text.as_bytes()).unwrap()))
    }

    fn github() -> Vec<Forge> {
        vec![Forge {
            host: "github.com".into(),
            provider: ForgeProvider::Github,
        }]
    }

    fn personal(entries: &[(&str, &str, &str)]) -> ForgeSet {
        let mut yaml = String::new();
        for (name, host, provider) in entries {
            yaml.push_str(&format!(
                "- name: '{name}'\n  kind: git\n  host: '{host}'\n  provider: '{provider}'\n"
            ));
        }
        let v = maknae_config::load_str(&yaml).unwrap();
        maknae_config::personal_forges_from_section(Some(&v)).unwrap()
    }

    fn git(server: &str, base: &str) -> BindingRequest {
        BindingRequest::Git(GitRef {
            server: server.into(),
            base: base.into(),
            change: None,
        })
    }

    fn built(
        r: Result<Option<Vec<RemoteUrl>>, Unreadable>,
        site: Option<Vec<Forge>>,
        p: &ForgeSet,
    ) -> Result<Built, String> {
        build(Vec::new(), r, site, p, Path::new("/w"))
    }

    #[test]
    fn a_remote_on_a_site_forge_is_sent() {
        let b = built(
            remotes(&["https://github.com/o/r.git"]),
            Some(github()),
            &ForgeSet::empty(),
        )
        .unwrap();
        assert_eq!(b.scope.bindings, [git("github.com", "o/r")]);
        assert!(b.scope.forges.is_empty());
        assert!(b.notes.is_empty(), "{:?}", b.notes);
    }

    #[test]
    fn a_gitea_remote_binds() {
        let p = personal(&[("lab", "git.lab.local", "gitea")]);
        let b = built(
            remotes(&["https://git.lab.local/o/r.git"]),
            Some(github()),
            &p,
        )
        .unwrap();
        assert_eq!(b.scope.bindings, [git("git.lab.local", "o/r")]);
        assert_eq!(
            b.scope.forges,
            [PersonalForge {
                name: "lab".into(),
                kind: "git".into(),
                host: "git.lab.local".into(),
                provider: "gitea".into(),
            }]
        );
    }

    #[test]
    fn nine_remotes_all_bind() {
        let urls: Vec<String> = (1..=9)
            .map(|n| format!("https://github.com/o/r{n}"))
            .collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let b = built(remotes(&refs), Some(github()), &ForgeSet::empty()).unwrap();
        assert_eq!(b.scope.bindings.len(), 9);
        assert!(b.notes.is_empty(), "{:?}", b.notes);
    }

    #[test]
    fn a_personal_forge_duplicating_a_site_host_is_dropped_before_matching() {
        let p = personal(&[("mine", "github.com", "github")]);
        let b = built(remotes(&["https://github.com/o/r"]), Some(github()), &p).unwrap();
        assert_eq!(b.scope.bindings, [git("github.com", "o/r")]);
        assert!(b.scope.forges.is_empty());
        assert!(b.notes.is_empty(), "{:?}", b.notes);
    }

    #[test]
    fn a_personal_forge_on_a_site_hostname_with_another_port_is_dropped() {
        let site = vec![Forge {
            host: "ghe.example:8443".into(),
            provider: ForgeProvider::Github,
        }];
        let p = personal(&[("mine", "ghe.example", "github")]);
        let b = built(remotes(&["https://ghe.example/o/r"]), Some(site), &p).unwrap();
        assert_eq!(b.scope.bindings, [git("ghe.example:8443", "o/r")]);
        assert!(b.scope.forges.is_empty());
        assert!(b.notes.is_empty(), "{:?}", b.notes);
    }

    #[test]
    fn a_refused_catalog_offers_personal_forges_only() {
        let p = personal(&[("lab", "git.lab.local", "gitea")]);
        let b = built(
            remotes(&["https://github.com/o/r", "https://git.lab.local/o/s"]),
            None,
            &p,
        )
        .unwrap();
        assert_eq!(b.scope.bindings, [git("git.lab.local", "o/s")]);
        let no_list: Vec<_> = b
            .notes
            .iter()
            .filter(|n| n.contains("no forge list"))
            .collect();
        assert_eq!(no_list.len(), 1, "{:?}", b.notes);
    }

    #[test]
    fn an_unreadable_checkout_is_one_note_and_no_binding() {
        let b = built(
            Err(Unreadable::GitFile("/w/.git".into())),
            Some(github()),
            &ForgeSet::empty(),
        )
        .unwrap();
        assert!(b.scope.bindings.is_empty());
        assert_eq!(b.notes, [crate::agent_session::CHECKOUT_UNREADABLE]);
    }

    #[test]
    fn an_oversized_scope_is_refused_before_sending() {
        let max = maknae_proto::ATTEMPT_REQUEST_MAX;
        let entries: Vec<String> = (0..17)
            .map(|n| format!("/s{n:02}/{}", "a".repeat(4000)))
            .collect();
        let why = match build(
            entries.clone(),
            Ok(None),
            Some(github()),
            &ForgeSet::empty(),
            Path::new("/w"),
        ) {
            Err(why) => why,
            Ok(_) => panic!("accepted"),
        };
        assert!(
            why.starts_with("the conversation's scope is too large to send (")
                && why.ends_with(&format!(
                    "; the limit is {max}): ~/.maknae/sensitive.yaml, ~/.maknae/forges.yaml and the checkout's remotes"
                )),
            "{why}"
        );
        assert!(build(
            entries[..16].to_vec(),
            Ok(None),
            Some(github()),
            &ForgeSet::empty(),
            Path::new("/w")
        )
        .is_ok());
    }

    #[test]
    fn echo_names_only_what_it_is_given() {
        assert!(echo(&[]).is_empty());
        let kept = [Binding::Git(GitBinding {
            server: "github.com".into(),
            base: "o/r".into(),
            head: None,
            change: None,
        })];
        assert_eq!(echo(&kept), ["bound: github.com/o/r"]);
    }
}
