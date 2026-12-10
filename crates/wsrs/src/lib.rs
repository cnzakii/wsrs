#![doc = include_str!("../README.md")]

mod connection;
mod deflate;
mod frame;
mod handshake;

pub use connection::{Config, Connection, Event, Role, State};
pub use deflate::{Deflate, DeflateParams};
pub use handshake::{
    Accepted, ClientOffer, HandshakeOptions, Header, InvalidRequest, InvalidResponse, accept_key,
    client_handshake, server_handshake,
};

/// The caller used the API in a way the protocol does not allow: sending on a
/// connection that is closing, an invalid close code, an oversized control
/// frame. The call had no effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalProtocolError(pub(crate) &'static str);

impl std::fmt::Display for LocalProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for LocalProtocolError {}
