//! `maknae-proxy` — the loopback forward proxy (#566). It embeds the proxy engine and asks
//! `maknaed` to decide every connection; it holds no policy of its own. Its control-plane
//! endpoint (#875) takes the kernel's stop state and closes the tunnels it covers.

pub mod audit;
pub mod boot;
pub mod control;
mod hop;
mod kernel;
pub mod policy;
mod screen;
#[cfg(test)]
mod test_fakes;
mod tickets;
