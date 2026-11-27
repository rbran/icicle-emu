#[cfg(feature = "cranelift")]
pub mod cranelift_backend;
pub mod custom_backend;
pub mod dummy_backend;
pub mod runtime;

pub use custom_backend::CompilationTarget;

pub use custom_backend::JIT;

#[cfg(feature = "cranelift")]
pub use cranelift_backend::JIT as DefaultJIT;

#[cfg(not(feature = "cranelift"))]
pub use dummy_backend::JIT as DefaultJIT;
