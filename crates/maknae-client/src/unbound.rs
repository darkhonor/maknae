use crate::Untrusted;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Unbound {
    pub subject: Subject,
    pub reason: Reason,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Repo {
    pub server: Untrusted,
    pub base: Untrusted,
    pub change: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Subject {
    Host(Untrusted),
    /// What the person wrote: prompt text.
    Written(Untrusted),
    Ref(Repo),
    More(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    UnknownServer,
    NotHttps,
    AmbiguousShorthand,
    AmbiguousForge,
    OverTheBound,
    NotInParent,
    NoForgeList,
    AmbiguousGitlabPath,
    NotListed,
}
