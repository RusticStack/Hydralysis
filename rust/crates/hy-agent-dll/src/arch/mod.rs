//! What differs by instruction set. Everything else in the agent is written once against this interface: `x64` is the x86-64
//! engine, `x86` the 32-bit one that runs under WOW64. One of them is compiled in and re-exported here.
mod stolen;
#[cfg(target_arch = "x86_64")]
mod x64;
#[cfg(target_arch = "x86_64")]
pub use x64::*;

#[cfg(target_arch = "x86")]
mod x86;
#[cfg(target_arch = "x86")]
pub use x86::*;

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
compile_error!("hy-agent-dll implements the x86-64 and x86 hook engines only");
