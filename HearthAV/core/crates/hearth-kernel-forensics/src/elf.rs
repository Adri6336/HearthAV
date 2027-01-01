//! Bounds-checked, zero-unsafe, overflow-proof ELF64 / ELF32 structural parser
//! shared by LKM, eBPF, and Initramfs forensic analyzers.

use crate::types::MAX_ELF_SECTIONS;
use thiserror::Error;

pub const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_BPF: u16 = 247;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_RELA: u32 = 4;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_REL: u32 = 9;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHN_UNDEF: u16 = 0;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ElfParseError(pub String);

#[derive(Debug, Clone)]
pub struct ElfSection {
    pub index: usize,
    pub name_off: u32,
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: usize,
    pub size: usize,
    pub link: u32,
    pub info: u32,
    pub entsize: usize,
}

#[derive(Debug, Clone)]
pub struct ElfProgramHeader {
    pub p_type: u32,
    pub flags: u32,
    pub offset: usize,
    pub filesz: usize,
    pub memsz: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedElf {
    pub is64: bool,
    pub is_le: bool,
    pub ei_class: u8,
    pub ei_data: u8,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub e_shoff: u64,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
    pub sections: Vec<ElfSection>,
    pub program_headers: Vec<ElfProgramHeader>,
    pub warnings: Vec<String>,
}

#[inline]
pub fn read_u16(data: &[u8], off: usize, is_le: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if is_le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

#[inline]
pub fn read_u32(data: &[u8], off: usize, is_le: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if is_le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

#[inline]
pub fn read_u64(data: &[u8], off: usize, is_le: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if is_le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

pub fn read_cstr_bounded(buf: &[u8], offset: usize, max_len: usize) -> String {
    let Some(tail) = buf.get(offset..) else {
        return String::new();
    };
    let limit = tail.len().min(max_len);
    let window = tail.get(..limit).unwrap_or(&[]);
    let end = memchr::memchr(0, window).unwrap_or(window.len());
    let slice = window.get(..end).unwrap_or(&[]);
    String::from_utf8_lossy(slice).into_owned()
}

/// Bounds-checked ELF64/32 parser (overflow-proof and crash-free).
pub fn parse_elf_structure(data: &[u8]) -> Result<ParsedElf, ElfParseError> {
    let n = data.len();
    if n < 52 || data.get(..4) != Some(ELF_MAGIC.as_slice()) {
        return Err(ElfParseError(
            "not a valid ELF or truncated ELF ident/header".to_string(),
        ));
    }

    let ei_class = data.get(4).copied().unwrap_or(0);
    let ei_data = data.get(5).copied().unwrap_or(0);
    if ei_class != 1 && ei_class != 2 {
        return Err(ElfParseError(format!("invalid ELF class: {ei_class}")));
    }
    if ei_data != 1 && ei_data != 2 {
        return Err(ElfParseError(format!("invalid ELF endianness: {ei_data}")));
    }

    let is64 = ei_class == 2;
    let is_le = ei_data == 1;

    let (
        e_type,
        e_machine,
        e_entry,
        e_phoff,
        e_shoff,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
        min_shentsize,
        min_phentsize,
    ) = if is64 {
        if n < 64 {
            return Err(ElfParseError(format!(
                "truncated ELF64 header ({n} < 64 bytes)"
            )));
        }
        let e_type = read_u16(data, 16, is_le).unwrap_or(0);
        let e_machine = read_u16(data, 18, is_le).unwrap_or(0);
        let e_entry = read_u64(data, 24, is_le).unwrap_or(0);
        let e_phoff = read_u64(data, 32, is_le).unwrap_or(0);
        let e_shoff = read_u64(data, 40, is_le).unwrap_or(0);
        let e_phentsize = read_u16(data, 54, is_le).unwrap_or(0);
        let e_phnum = read_u16(data, 56, is_le).unwrap_or(0);
        let e_shentsize = read_u16(data, 58, is_le).unwrap_or(0);
        let e_shnum = read_u16(data, 60, is_le).unwrap_or(0);
        let e_shstrndx = read_u16(data, 62, is_le).unwrap_or(0);
        (
            e_type,
            e_machine,
            e_entry,
            e_phoff,
            e_shoff,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
            64usize,
            56usize,
        )
    } else {
        let e_type = read_u16(data, 16, is_le).unwrap_or(0);
        let e_machine = read_u16(data, 18, is_le).unwrap_or(0);
        let e_entry = read_u32(data, 24, is_le).unwrap_or(0) as u64;
        let e_phoff = read_u32(data, 28, is_le).unwrap_or(0) as u64;
        let e_shoff = read_u32(data, 32, is_le).unwrap_or(0) as u64;
        let e_phentsize = read_u16(data, 42, is_le).unwrap_or(0);
        let e_phnum = read_u16(data, 44, is_le).unwrap_or(0);
        let e_shentsize = read_u16(data, 46, is_le).unwrap_or(0);
        let e_shnum = read_u16(data, 48, is_le).unwrap_or(0);
        let e_shstrndx = read_u16(data, 50, is_le).unwrap_or(0);
        (
            e_type,
            e_machine,
            e_entry,
            e_phoff,
            e_shoff,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
            40usize,
            32usize,
        )
    };

    let mut sections: Vec<ElfSection> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if e_shoff != 0 && e_shnum > 0 {
        let shnum_usize = e_shnum as usize;
        let shentsize_usize = e_shentsize as usize;
        if shnum_usize > MAX_ELF_SECTIONS {
            return Err(ElfParseError(format!("excessive e_shnum={e_shnum}")));
        }
        if shentsize_usize < min_shentsize {
            return Err(ElfParseError(format!(
                "invalid e_shentsize={e_shentsize} < {min_shentsize}"
            )));
        }
        let shoff_usize = usize::try_from(e_shoff)
            .map_err(|_| ElfParseError(format!("e_shoff out of range: {e_shoff}")))?;
        let sh_table_bytes = shnum_usize
            .checked_mul(shentsize_usize)
            .ok_or_else(|| ElfParseError("section header table size overflow".to_string()))?;
        let sh_table_end = shoff_usize
            .checked_add(sh_table_bytes)
            .ok_or_else(|| ElfParseError("section header table end overflow".to_string()))?;
        if shoff_usize >= n || sh_table_end > n {
            return Err(ElfParseError(format!(
                "section header table out of bounds (e_shoff={e_shoff}, e_shnum={e_shnum}, end={sh_table_end}, size={n})"
            )));
        }

        sections.reserve(shnum_usize);
        for idx in 0..shnum_usize {
            let off = shoff_usize + idx * shentsize_usize;
            let (sh_name, sh_type, sh_flags, sh_addr, sh_offset_u64, sh_size_u64, sh_link, sh_info, sh_entsize_u64) =
                if is64 {
                    (
                        read_u32(data, off, is_le).unwrap_or(0),
                        read_u32(data, off + 4, is_le).unwrap_or(0),
                        read_u64(data, off + 8, is_le).unwrap_or(0),
                        read_u64(data, off + 16, is_le).unwrap_or(0),
                        read_u64(data, off + 24, is_le).unwrap_or(0),
                        read_u64(data, off + 32, is_le).unwrap_or(0),
                        read_u32(data, off + 40, is_le).unwrap_or(0),
                        read_u32(data, off + 44, is_le).unwrap_or(0),
                        read_u64(data, off + 56, is_le).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32(data, off, is_le).unwrap_or(0),
                        read_u32(data, off + 4, is_le).unwrap_or(0),
                        read_u32(data, off + 8, is_le).unwrap_or(0) as u64,
                        read_u32(data, off + 12, is_le).unwrap_or(0) as u64,
                        read_u32(data, off + 16, is_le).unwrap_or(0) as u64,
                        read_u32(data, off + 20, is_le).unwrap_or(0) as u64,
                        read_u32(data, off + 24, is_le).unwrap_or(0),
                        read_u32(data, off + 28, is_le).unwrap_or(0),
                        read_u32(data, off + 36, is_le).unwrap_or(0) as u64,
                    )
                };

            let sh_offset = usize::try_from(sh_offset_u64).unwrap_or(usize::MAX);
            let sh_size = usize::try_from(sh_size_u64).unwrap_or(usize::MAX);
            if sh_type != SHT_NOBITS {
                let sec_end = sh_offset.checked_add(sh_size);
                if sh_offset > n || sec_end.is_none_or(|e| e > n) {
                    return Err(ElfParseError(format!(
                        "section #{idx} out of bounds (sh_offset={sh_offset_u64}, sh_size={sh_size_u64}, file_size={n})"
                    )));
                }
            }

            sections.push(ElfSection {
                index: idx,
                name_off: sh_name,
                name: String::new(),
                sh_type,
                flags: sh_flags,
                addr: sh_addr,
                offset: sh_offset,
                size: sh_size,
                link: sh_link,
                info: sh_info,
                entsize: usize::try_from(sh_entsize_u64).unwrap_or(0),
            });
        }

        let shstr_idx = if e_shstrndx == 0xFFFF {
            sections.first().map_or(0, |s| s.link as usize)
        } else {
            e_shstrndx as usize
        };
        if shstr_idx != 0 {
            let Some(shstr_sec) = sections.get(shstr_idx) else {
                return Err(ElfParseError(format!(
                    "e_shstrndx={shstr_idx} >= e_shnum={}",
                    sections.len()
                )));
            };
            let shstr_bytes = data
                .get(shstr_sec.offset..shstr_sec.offset.saturating_add(shstr_sec.size))
                .unwrap_or(&[]);
            if !shstr_bytes.is_empty() && shstr_bytes.last().copied() != Some(0) {
                warnings.push("shstrtab_not_null_terminated".to_string());
            }
            for sec in &mut sections {
                sec.name = read_cstr_bounded(shstr_bytes, sec.name_off as usize, 4096);
            }
        }
    }

    let mut program_headers: Vec<ElfProgramHeader> = Vec::new();
    let phnum_usize = e_phnum as usize;
    let phentsize_usize = e_phentsize as usize;
    if e_phoff != 0 && phnum_usize > 0 && phnum_usize <= 1024 && phentsize_usize >= min_phentsize {
        if let Ok(phoff_usize) = usize::try_from(e_phoff) {
            if let Some(ph_end) = phnum_usize
                .checked_mul(phentsize_usize)
                .and_then(|sz| phoff_usize.checked_add(sz))
            {
                if phoff_usize < n && ph_end <= n {
                    program_headers.reserve(phnum_usize);
                    for idx in 0..phnum_usize {
                        let off = phoff_usize + idx * phentsize_usize;
                        let (p_type, p_flags, p_offset, p_filesz, p_memsz) = if is64 {
                            (
                                read_u32(data, off, is_le).unwrap_or(0),
                                read_u32(data, off + 4, is_le).unwrap_or(0),
                                read_u64(data, off + 8, is_le).unwrap_or(0),
                                read_u64(data, off + 32, is_le).unwrap_or(0),
                                read_u64(data, off + 40, is_le).unwrap_or(0),
                            )
                        } else {
                            (
                                read_u32(data, off, is_le).unwrap_or(0),
                                read_u32(data, off + 24, is_le).unwrap_or(0),
                                read_u32(data, off + 4, is_le).unwrap_or(0) as u64,
                                read_u32(data, off + 16, is_le).unwrap_or(0) as u64,
                                read_u32(data, off + 20, is_le).unwrap_or(0) as u64,
                            )
                        };
                        program_headers.push(ElfProgramHeader {
                            p_type,
                            flags: p_flags,
                            offset: usize::try_from(p_offset).unwrap_or(usize::MAX),
                            filesz: usize::try_from(p_filesz).unwrap_or(usize::MAX),
                            memsz: usize::try_from(p_memsz).unwrap_or(usize::MAX),
                        });
                    }
                }
            }
        }
    }

    Ok(ParsedElf {
        is64,
        is_le,
        ei_class,
        ei_data,
        e_type,
        e_machine,
        e_entry,
        e_shoff,
        e_shentsize,
        e_shnum,
        e_shstrndx,
        sections,
        program_headers,
        warnings,
    })
}

/// Returns true if `buf` at `offset` starts with a valid ELF header whose `e_machine == EM_BPF`.
pub fn is_em_bpf_header(buf: &[u8], offset: usize) -> bool {
    let Some(hdr) = buf.get(offset..offset.saturating_add(20)) else {
        return false;
    };
    if hdr.get(..4) != Some(ELF_MAGIC.as_slice()) {
        return false;
    }
    let ei_class = hdr.get(4).copied().unwrap_or(0);
    let ei_data = hdr.get(5).copied().unwrap_or(0);
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        return false;
    }
    let is_le = ei_data == 1;
    read_u16(hdr, 18, is_le) == Some(EM_BPF)
}

/// Estimate exact byte size of an embedded ELF inside a larger buffer.
pub fn estimate_embedded_elf_size(buf: &[u8], start: usize) -> usize {
    let Some(rem_slice) = buf.get(start..) else {
        return 0;
    };
    let rem = rem_slice.len();
    if rem < 64 || rem_slice.get(..4) != Some(ELF_MAGIC.as_slice()) {
        return 0;
    }
    let ei_class = rem_slice.get(4).copied().unwrap_or(0);
    let ei_data = rem_slice.get(5).copied().unwrap_or(0);
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        return 0;
    }
    let is64 = ei_class == 2;
    let is_le = ei_data == 1;

    let (e_shoff_u64, e_shentsize, e_shnum, min_sh) = if is64 {
        (
            read_u64(rem_slice, 40, is_le).unwrap_or(0),
            read_u16(rem_slice, 58, is_le).unwrap_or(0) as usize,
            read_u16(rem_slice, 60, is_le).unwrap_or(0) as usize,
            64usize,
        )
    } else {
        (
            read_u32(rem_slice, 32, is_le).unwrap_or(0) as u64,
            read_u16(rem_slice, 46, is_le).unwrap_or(0) as usize,
            read_u16(rem_slice, 48, is_le).unwrap_or(0) as usize,
            40usize,
        )
    };

    if e_shoff_u64 == 0 || e_shnum == 0 || e_shnum > MAX_ELF_SECTIONS || e_shentsize < min_sh {
        return rem.min(1024 * 1024);
    }
    let Ok(e_shoff) = usize::try_from(e_shoff_u64) else {
        return 0;
    };
    let Some(sh_end) = e_shnum
        .checked_mul(e_shentsize)
        .and_then(|sz| e_shoff.checked_add(sz))
    else {
        return 0;
    };
    if sh_end > rem {
        return 0;
    }

    let mut max_end = sh_end;
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        let (sh_type, sh_offset_u64, sh_size_u64) = if is64 {
            (
                read_u32(rem_slice, off + 4, is_le).unwrap_or(0),
                read_u64(rem_slice, off + 24, is_le).unwrap_or(0),
                read_u64(rem_slice, off + 32, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(rem_slice, off + 4, is_le).unwrap_or(0),
                read_u32(rem_slice, off + 16, is_le).unwrap_or(0) as u64,
                read_u32(rem_slice, off + 20, is_le).unwrap_or(0) as u64,
            )
        };
        if sh_type != SHT_NOBITS {
            let Ok(sh_offset) = usize::try_from(sh_offset_u64) else {
                return 0;
            };
            let Ok(sh_size) = usize::try_from(sh_size_u64) else {
                return 0;
            };
            let Some(end_i) = sh_offset.checked_add(sh_size) else {
                return 0;
            };
            if end_i > rem {
                return 0;
            }
            if end_i > max_end {
                max_end = end_i;
            }
        }
    }
    max_end
}
