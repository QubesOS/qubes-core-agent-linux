#![deny(unsafe_code)]
//! Both ends of the qubes.ConnectUDP data path: qvm-connect-udp in the
//! calling qube and the qubes.ConnectUDP service in the target qube.
pub mod egress;
pub mod outbox;
pub mod room;
pub mod sys;
