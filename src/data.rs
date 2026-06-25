//! Data-channel handling: passive (server listens, client connects) and active
//! (server connects back to the client) modes.

use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};

pub enum DataConn {
    None,
    /// PASV/EPSV: a listener already bound in the passive port range.
    Passive(TcpListener),
    /// PORT/EPRT: the client address to connect back to.
    Active(SocketAddr),
}

impl DataConn {
    /// Establish the data connection, consuming the prepared state.
    pub async fn open(self) -> std::io::Result<TcpStream> {
        match self {
            DataConn::Passive(listener) => {
                let (stream, _peer) = listener.accept().await?;
                Ok(stream)
            }
            DataConn::Active(addr) => TcpStream::connect(addr).await,
            DataConn::None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no data connection (use PASV or PORT first)",
            )),
        }
    }
}
