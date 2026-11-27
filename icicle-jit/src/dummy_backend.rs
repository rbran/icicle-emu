use icicle_cpu::Cpu;

use crate::CompilationTarget;
use crate::custom_backend::JitCode;

#[derive(Debug)]
pub enum ModuleError {}
impl std::fmt::Display for ModuleError {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}
impl std::error::Error for ModuleError {}
pub type ModuleResult<T> = Result<T, ModuleError>;

pub struct JIT {}

#[derive(Clone, Copy)]
pub struct DummyCode;
impl JitCode for DummyCode {
    unsafe fn execute(&mut self, _cpu: *mut Cpu, _addr: u64) -> u64 {
        0
    }
}

impl crate::JIT for JIT {
    type Error = ModuleError;
    type Code = DummyCode;

    #[inline(always)]
    fn new(_cpu: &icicle_cpu::Cpu) -> Self {
        Self {}
    }

    #[inline(always)]
    fn clear(&mut self) {}

    #[inline(always)]
    unsafe fn reset(&mut self) {}

    #[inline(always)]
    fn should_purge(&self) -> bool {
        false
    }

    #[inline(always)]
    fn invalidate(&mut self, _block_id: usize) {}

    #[inline(always)]
    fn lookup_fast(&self, _addr: u64) -> Option<Self::Code> {
        None
    }

    #[inline(always)]
    fn add_fast_lookup(&mut self, _addr: u64, _entry: Self::Code) {}

    #[inline(always)]
    fn remove_fast_lookup(&mut self, _addr: u64) {}

    #[inline(always)]
    fn clear_fast_lookup(&mut self) {}

    #[inline(always)]
    fn compile(&mut self, _target: &CompilationTarget) -> ModuleResult<()> {
        Ok(())
    }

    #[inline(always)]
    fn compile_debug(
        &mut self,
        _target: &CompilationTarget,
    ) -> ModuleResult<(Self::Code, u32, String, String)> {
        Ok((DummyCode, 8, "DummyJIT".into(), "DummyJitDump".into()))
    }

    #[inline(always)]
    fn dump_jit_mapping(
        &self,
        _path: &std::path::Path,
        _debug_info: &icicle_cpu::debug_info::DebugInfo,
    ) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn add_jit_hit(&mut self, _num: u64) {}

    #[inline(always)]
    fn add_jit_miss(&mut self, _num: u64) {}

    #[inline(always)]
    fn get_entry_point(&self, _addr: u64) -> Option<Self::Code> {
        None
    }

    #[inline(always)]
    fn dead(&self) -> usize {
        0
    }

    #[inline(always)]
    fn il_dump(&mut self) -> Option<&str> {
        None
    }

    #[inline(always)]
    fn set_il_dump(&mut self, _value: Option<String>) {}

    #[inline(always)]
    fn address_not_translated(&self) -> Self::Code {
        DummyCode
    }

    #[inline(always)]
    fn switch_to_interpreter(&self) -> Self::Code {
        DummyCode
    }

    #[inline(always)]
    fn jit_compilation_error(&self) -> Self::Code {
        DummyCode
    }
}
