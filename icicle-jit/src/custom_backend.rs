use std::mem::offset_of;

use icicle_cpu::cpu::Fuel;
use icicle_cpu::lifter::Block as IcicleBlock;
use icicle_cpu::{Cpu, Exception, Regs};

pub const CPU_BLOCK_OFFSET: usize = offset_of!(Cpu, block_offset);
pub const CPU_BLOCK_ID_OFFSET: usize = offset_of!(Cpu, block_id);
pub const CPU_FUEL_REMAINING_OFFSET: usize = offset_of!(Cpu, fuel) + offset_of!(Fuel, remaining);
pub const CPU_EXCEPTION_CODE_OFFSET: usize =
    offset_of!(Cpu, exception) + offset_of!(Exception, code);
pub const CPU_EXCEPTION_VALUE_OFFSET: usize =
    offset_of!(Cpu, exception) + offset_of!(Exception, value);

/// Returns the offset of the given varnode relative to the start of the `Cpu` struct.
pub fn var_offset(var: pcode::VarNode) -> i32 {
    (offset_of!(Cpu, regs) + Regs::var_offset(var) as usize).try_into().unwrap()
}

pub struct CompilationTarget<'a> {
    pub blocks: &'a [IcicleBlock],
    pub targets: &'a [usize],
}

impl<'a> CompilationTarget<'a> {
    pub fn new(blocks: &'a [IcicleBlock], targets: &'a [usize]) -> Self {
        Self { blocks, targets }
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, &IcicleBlock)> {
        self.targets.iter().copied().map(|id| (id, &self.blocks[id]))
    }

    pub fn entry_points(&self) -> impl Iterator<Item = u64> + '_ {
        self.targets.iter().copied().filter_map(|id| self.blocks[id].entry)
    }
}

pub trait JitCode {
    unsafe fn execute(&mut self, cpu: *mut Cpu, addr: u64) -> u64;
}

pub trait JIT: Sized {
    type Error: std::error::Error;
    type Code: JitCode + Clone;

    // TODO make new return a result?
    fn new(cpu: &icicle_cpu::Cpu) -> Self;
    /// Fully clear and re-initialize that state of the JIT.
    ///
    /// # Safety
    ///
    /// This invalidates any references to the JITed functions.
    ///
    /// @fixme: Prevent any references to JITed functions from occuring outside of the JIT.
    fn clear(&mut self);
    unsafe fn reset(&mut self);
    /// Returns whether we should purge the jit cache.
    fn should_purge(&self) -> bool;
    /// Invalidates any generated code that references the specified block.
    fn invalidate(&mut self, block_id: usize);
    fn lookup_fast(&self, addr: u64) -> Option<Self::Code>;
    fn add_fast_lookup(&mut self, addr: u64, entry: Self::Code);
    fn remove_fast_lookup(&mut self, addr: u64);
    fn clear_fast_lookup(&mut self);
    fn compile(&mut self, target: &CompilationTarget) -> Result<(), Self::Error>;
    fn compile_debug(
        &mut self,
        target: &CompilationTarget,
    ) -> Result<(Self::Code, u32, String, String), Self::Error>;
    fn dump_jit_mapping(
        &self,
        path: &std::path::Path,
        debug_info: &icicle_cpu::debug_info::DebugInfo,
    ) -> std::io::Result<()>;
    fn add_jit_hit(&mut self, num: u64);
    fn add_jit_miss(&mut self, num: u64);
    fn get_entry_point(&self, addr: u64) -> Option<Self::Code>;
    fn dead(&self) -> usize;
    fn il_dump(&mut self) -> Option<&str>;
    fn set_il_dump(&mut self, value: Option<String>);
    fn address_not_translated(&self) -> Self::Code;
    fn switch_to_interpreter(&self) -> Self::Code;
    fn jit_compilation_error(&self) -> Self::Code;
}

const FAST_LOOKUP_TABLE_SIZE: usize = 0x10000;

pub struct DefaultFastLookupTable<F> {
    /// The JIT functions for each address that are currently active.
    active: Box<[(u64, F); FAST_LOOKUP_TABLE_SIZE]>,
}

impl<F: Copy> DefaultFastLookupTable<F> {
    pub fn new(initial_value: (u64, F)) -> Self {
        Self {
            // Exploit the fact that `vec![]` has a specialized implementation using `#[rustc_box]`
            active: vec![initial_value; FAST_LOOKUP_TABLE_SIZE]
                .into_boxed_slice()
                .try_into()
                .ok()
                .unwrap(),
        }
    }

    #[inline(always)]
    pub fn clear(&mut self, initial_value: (u64, F)) {
        self.active.fill(initial_value);
    }
}

impl<F: Clone> DefaultFastLookupTable<F> {
    pub fn new_with(mut initial_value_gen: impl FnMut() -> (u64, F)) -> Self {
        Self {
            active: (0..FAST_LOOKUP_TABLE_SIZE)
                .map(|_i| initial_value_gen())
                .collect::<Vec<_>>()
                .into_boxed_slice()
                .try_into()
                .ok()
                .unwrap(),
        }
    }

    #[inline(always)]
    pub fn lookup_key(addr: u64) -> usize {
        addr as usize % FAST_LOOKUP_TABLE_SIZE
    }

    #[inline(always)]
    pub fn set_entry(&mut self, addr: u64, value: (u64, F)) {
        self.active[Self::lookup_key(addr)] = value;
    }

    #[inline(always)]
    pub fn lookup_fast(&self, addr: u64) -> Option<F> {
        let (key, entry) = &self.active[Self::lookup_key(addr)];
        if addr == *key { Some(entry.clone()) } else { None }
    }

    #[inline(always)]
    pub fn add_fast_lookup(&mut self, addr: u64, entry: F) {
        self.active[Self::lookup_key(addr)] = (addr, entry);
    }

    #[inline(always)]
    pub fn clear_with(&mut self, initial_value_gen: impl FnMut() -> (u64, F)) {
        self.active.fill_with(initial_value_gen);
    }
}
