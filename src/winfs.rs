//! Thin wrappers over the Windows file APIs used by the scanner and the deletion layer.
//! Nothing here opens file *contents*, so cloud placeholders are never downloaded.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::Storage::FileSystem::*;
use windows::core::PCWSTR;

pub const ATTR_DIRECTORY: u32 = 0x10;
pub const ATTR_REPARSE: u32 = 0x400;
pub const ATTR_OFFLINE: u32 = 0x1000;
pub const ATTR_RECALL_ON_OPEN: u32 = 0x4_0000;
pub const ATTR_RECALL_ON_DATA: u32 = 0x40_0000;
pub const ATTR_CLOUD: u32 = ATTR_OFFLINE | ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA;

pub const ACCESS_LIST: u32 = 0x1;
pub const ACCESS_READ_ATTRIBUTES: u32 = 0x80;
pub const ACCESS_WRITE_ATTRIBUTES: u32 = 0x100;
pub const ACCESS_DELETE: u32 = 0x1_0000;
pub const ACCESS_GENERIC_WRITE: u32 = 0x4000_0000;
pub const SHARE_NONE: u32 = 0;
pub const SHARE_READ_WRITE: u32 = 0x1 | 0x2;
pub const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

pub const ERR_ACCESS_DENIED: u32 = 5;
pub const ERR_SHARING: u32 = 32;
pub const ERR_LOCK: u32 = 33;

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// `\\?\` form of an absolute drive path, so long paths work.
pub fn verbatim(path: &Path) -> Vec<u16> {
    let s = path.as_os_str();
    let text = s.to_string_lossy();
    if text.len() >= 3 && text.as_bytes()[1] == b':' {
        let mut v: Vec<u16> = r"\\?\".encode_utf16().collect();
        v.extend(s.encode_wide());
        if text.len() == 2 {
            v.push(u16::from(b'\\'));
        }
        v.push(0);
        v
    } else {
        wide(s)
    }
}

pub fn strip_verbatim(text: &str) -> &str {
    text.strip_prefix(r"\\?\").unwrap_or(text)
}

/// Win32 error number from a `windows` crate error (0 if it is not a Win32 error).
pub fn win32_code(e: &windows::core::Error) -> u32 {
    let hr = e.code().0 as u32;
    if hr >> 16 == 0x8007 { hr & 0xFFFF } else { hr }
}

pub struct Handle(pub HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Open a file or folder itself (never the target of a link).
pub fn open(path: &Path, access: u32, share: u32) -> Result<Handle, u32> {
    let name = verbatim(path);
    unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            access,
            FILE_SHARE_MODE(share),
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map(Handle)
    .map_err(|e| win32_code(&e))
}

#[derive(Clone, Copy, Debug)]
pub struct HandleInfo {
    pub attributes: u32,
    pub id: u64,
}

pub fn handle_info(h: &Handle) -> Result<HandleInfo, u32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(h.0, &mut info) }.map_err(|e| win32_code(&e))?;
    Ok(HandleInfo {
        attributes: info.dwFileAttributes,
        id: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}

/// (bytes on disk, number of hard links)
pub fn standard_info(h: &Handle) -> Result<(u64, u32), u32> {
    let mut info = FILE_STANDARD_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FileStandardInfo,
            (&raw mut info).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    }
    .map_err(|e| win32_code(&e))?;
    Ok((info.AllocationSize.max(0) as u64, info.NumberOfLinks))
}

/// Path and attributes information for `path` itself.
pub fn stat(path: &Path) -> Result<HandleInfo, u32> {
    handle_info(&open(path, ACCESS_READ_ATTRIBUTES, SHARE_ALL)?)
}

/// Mark the open file (opened with DELETE access) to go when it is closed, or take the mark
/// back. Windows refuses the mark for a file that is mapped or running.
pub fn mark_for_delete(h: &Handle, delete: bool) -> Result<(), u32> {
    let flags = if delete {
        FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0
    } else {
        0
    };
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(flags),
    };
    let result = unsafe {
        SetFileInformationByHandle(
            h.0,
            FileDispositionInfoEx,
            (&raw const ex).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    match result {
        Ok(()) => Ok(()),
        // Filesystems without the extended call (FAT, some network shares).
        Err(e) if matches!(win32_code(&e), 1 | 50 | 87) => {
            let basic = FILE_DISPOSITION_INFO {
                DeleteFile: delete.into(),
            };
            unsafe {
                SetFileInformationByHandle(
                    h.0,
                    FileDispositionInfo,
                    (&raw const basic).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            }
            .map_err(|e| win32_code(&e))
        }
        Err(e) => Err(win32_code(&e)),
    }
}

/// Delete through an already-open handle (opened with DELETE access).
pub fn delete_by_handle(h: &Handle) -> Result<(), u32> {
    mark_for_delete(h, true)
}

/// Created, last written and metadata-changed times.
pub fn times(h: &Handle) -> Result<[i64; 3], u32> {
    let mut info = FILE_BASIC_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FileBasicInfo,
            (&raw mut info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .map_err(|e| win32_code(&e))?;
    Ok([info.CreationTime, info.LastWriteTime, info.ChangeTime])
}

/// The clock file times are stamped from, in 100 ns steps since 1601.
pub fn now() -> i64 {
    let t = unsafe { windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime() };
    (i64::from(t.dwHighDateTime) << 32) | i64::from(t.dwLowDateTime)
}

/// Is any process using one of these files, including as a running program or a loaded
/// library? Asks Windows' Restart Manager; it is only a question and changes nothing.
pub fn in_use_by_any(paths: &[PathBuf]) -> Result<bool, u32> {
    use windows::Win32::System::RestartManager::*;
    use windows::core::PWSTR;
    let mut session = 0u32;
    let mut session_key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    let started = unsafe { RmStartSession(&mut session, None, PWSTR(session_key.as_mut_ptr())) };
    if started.0 != 0 {
        return Err(started.0);
    }
    let names: Vec<Vec<u16>> = paths.iter().map(wide).collect();
    let pointers: Vec<PCWSTR> = names.iter().map(|n| PCWSTR(n.as_ptr())).collect();
    let mut result = unsafe { RmRegisterResources(session, Some(&pointers), None, None) };
    let (mut needed, mut count, mut reasons) = (0u32, 0u32, 0u32);
    if result.0 == 0 {
        result = unsafe { RmGetList(session, &mut needed, &mut count, None, &mut reasons) };
    }
    unsafe {
        let _ = RmEndSession(session);
    }
    // 234 is ERROR_MORE_DATA: there are processes to list.
    match result.0 {
        0 => Ok(needed > 0),
        234 => Ok(true),
        e => Err(e),
    }
}

#[derive(Debug)]
pub struct Entry {
    pub name: OsString,
    pub attributes: u32,
    pub allocated: u64,
    /// Length of the file's contents.
    pub len: u64,
    /// Created, written and changed, as the folder listing has them.
    pub times: [i64; 3],
    pub id: u64,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.attributes & ATTR_DIRECTORY != 0
    }
    pub fn is_reparse(&self) -> bool {
        self.attributes & ATTR_REPARSE != 0
    }
}

/// List a folder through an open handle, with allocated sizes and file IDs.
pub fn list_handle(h: &Handle) -> Result<Vec<Entry>, u32> {
    let mut buf = vec![0u64; 8 * 1024];
    let bytes = (buf.len() * 8) as u32;
    let mut out = Vec::new();
    loop {
        let r = unsafe {
            GetFileInformationByHandleEx(
                h.0,
                FileIdBothDirectoryInfo,
                buf.as_mut_ptr().cast(),
                bytes,
            )
        };
        if let Err(e) = r {
            let code = win32_code(&e);
            if code == ERROR_NO_MORE_FILES.0 {
                return Ok(out);
            }
            return Err(code);
        }
        let base = buf.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            // SAFETY: the kernel fills the buffer with a chain of FILE_ID_BOTH_DIR_INFO
            // records; NextEntryOffset and FileNameLength stay inside the buffer.
            let (record, name) = unsafe {
                let p = base.add(offset).cast::<FILE_ID_BOTH_DIR_INFO>();
                let record = p.read_unaligned();
                let name_ptr = (&raw const (*p).FileName).cast::<u16>();
                let name = std::slice::from_raw_parts(name_ptr, record.FileNameLength as usize / 2);
                (record, name)
            };
            const DOT: u16 = b'.' as u16;
            if name != [DOT] && name != [DOT, DOT] {
                out.push(Entry {
                    name: OsString::from_wide(name),
                    attributes: record.FileAttributes,
                    allocated: record.AllocationSize.max(0) as u64,
                    len: record.EndOfFile.max(0) as u64,
                    times: [record.CreationTime, record.LastWriteTime, record.ChangeTime],
                    id: record.FileId as u64,
                });
            }
            if record.NextEntryOffset == 0 {
                break;
            }
            offset += record.NextEntryOffset as usize;
        }
    }
}

pub fn list(path: &Path) -> Result<Vec<Entry>, u32> {
    list_handle(&open(path, ACCESS_LIST, SHARE_ALL)?)
}

/// Expand 8.3 short names. Fails if the path does not exist.
pub fn long_path(path: &Path) -> Result<PathBuf, u32> {
    let input = verbatim(path);
    let mut out = vec![0u16; 32 * 1024];
    let n = unsafe { GetLongPathNameW(PCWSTR(input.as_ptr()), Some(&mut out)) } as usize;
    if n == 0 || n >= out.len() {
        return Err(win32_code(&windows::core::Error::from_thread()));
    }
    let s = OsString::from_wide(&out[..n]);
    Ok(PathBuf::from(strip_verbatim(&s.to_string_lossy())))
}

/// Where an open handle really points, after all links in the path are resolved.
pub fn final_path(h: &Handle) -> Result<PathBuf, u32> {
    let mut out = vec![0u16; 32 * 1024];
    let n = unsafe { GetFinalPathNameByHandleW(h.0, &mut out, FILE_NAME_NORMALIZED) } as usize;
    if n == 0 || n >= out.len() {
        return Err(win32_code(&windows::core::Error::from_thread()));
    }
    let s = OsString::from_wide(&out[..n])
        .to_string_lossy()
        .into_owned();
    Ok(PathBuf::from(strip_verbatim(&s)))
}

pub fn free_and_total(path: &Path) -> Option<(u64, u64)> {
    let name = wide(path);
    let (mut free, mut total) = (0u64, 0u64);
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(name.as_ptr()),
            Some(&mut free),
            Some(&mut total),
            None,
        )
    }
    .ok()?;
    Some((free, total))
}

pub fn is_fixed_drive(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let Some(root) = text.get(..2) else {
        return false;
    };
    let name = wide(format!("{root}\\"));
    // DRIVE_FIXED == 3
    unsafe { GetDriveTypeW(PCWSTR(name.as_ptr())) == 3 }
}

/// Ready drives such as `C:\`.
pub fn drives() -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| PathBuf::from(format!("{}:\\", (b'A' + i) as char)))
        .filter(|p| free_and_total(p).is_some())
        .collect()
}

pub fn volume_guid(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let root = wide(format!("{}\\", text.get(..2)?));
    let mut out = [0u16; 64];
    unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(root.as_ptr()), &mut out) }.ok()?;
    let s = String::from_utf16_lossy(&out);
    let start = s.find('{')?;
    let end = s.find('}')?;
    Some(s[start..=end].to_string())
}

pub fn is_elevated() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool()
}
