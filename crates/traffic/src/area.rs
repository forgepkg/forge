//! What a request that addressed no repository asked for: the web UI, one of
//! the APIs, or one of the ways to sign in; at which URL, and how it was
//! answered.

/// A request to no repository, as it is counted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Outside {
    pub area: Area,
    /// The path of its URL, without anything secret; [`OTHER`](crate::OTHER)
    /// past the bounds on how many are told apart.
    pub path: String,
    /// The status it was answered with.
    pub status: u16,
}

/// A part of Forge outside the repositories. Its id ([`Area::as_str`]) is
/// what the files and the admin API name it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Area {
    /// The web UI's pages and assets.
    Ui,
    /// The admin API.
    AdminApi,
    /// The browse and search API the web UI reads the repositories through.
    BrowseApi,
    /// A signed-in user's own session (sign-out included) and API tokens.
    AccountApi,
    /// What the login page asks before a way to sign in is chosen.
    SignIn,
    /// A sign-in with a password on the login page.
    SignInPassword,
    /// A sign-in at an identity provider (OpenID Connect).
    SignInSso,
    /// A command-line client's sign-in, approved in the browser: npm's web
    /// login and the device authorization grant.
    SignInCli,
    /// The registry's version check and token service, which every Docker
    /// client asks before it pulls or pushes.
    SignInDocker,
    /// A CI job's token exchanged for an API key (trusted publishing).
    SignInCi,
    /// An invitation opened and accepted.
    SignInInvitation,
    /// Forge's own OIDC issuer: its discovery document and keys, which an
    /// identity provider reads.
    Issuer,
    /// A repository's address that led to none: no repository has the name,
    /// or the request's credentials were refused before it was looked up.
    Unresolved,
}

impl Area {
    /// The area's id.
    pub const fn as_str(self) -> &'static str {
        match self {
            Area::Ui => "ui",
            Area::AdminApi => "api-admin",
            Area::BrowseApi => "api-browse",
            Area::AccountApi => "api-account",
            Area::SignIn => "sign-in",
            Area::SignInPassword => "sign-in-password",
            Area::SignInSso => "sign-in-sso",
            Area::SignInCli => "sign-in-cli",
            Area::SignInDocker => "sign-in-docker",
            Area::SignInCi => "sign-in-ci",
            Area::SignInInvitation => "sign-in-invitation",
            Area::Issuer => "oidc-issuer",
            Area::Unresolved => "unresolved",
        }
    }
}
