//! Move to the Recycle Bin, and never delete permanently instead.

use std::path::Path;
use std::sync::{Arc, Mutex};

use windows::Win32::Foundation::E_ABORT;
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
};
use windows::Win32::UI::Shell::*;
use windows::core::{HRESULT, PCWSTR, Ref, implement};
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::winfs;

/// The Recycle Bin of one drive, as it is now.
#[derive(Clone, Copy, Debug)]
pub struct Bin {
    pub disabled: bool,
    pub capacity: u64,
    /// `None` if Windows would not say.
    pub used: Option<u64>,
}

/// Would an item of this size fit without Windows discarding anything already there?
pub fn bin_accepts(bin: &Bin, size: u64) -> Result<(), String> {
    if bin.disabled {
        return Err(
            "The Recycle Bin is switched off for this drive, so it was left in place.".into(),
        );
    }
    if size > bin.capacity {
        return Err("Too big for the Recycle Bin, so it was left in place.".into());
    }
    match bin.used {
        None => Err(
            "Windows would not say how full the Recycle Bin is, so it was left in place.".into(),
        ),
        Some(used) if used.saturating_add(size) > bin.capacity => Err(
            "The Recycle Bin is too full: adding this would make Windows permanently delete \
             older things in it. It was left in place. Empty the bin yourself if you are \
             happy to, then try again."
                .into(),
        ),
        Some(_) => Ok(()),
    }
}

fn bin_used(path: &Path) -> Option<u64> {
    let root = winfs::wide(path.ancestors().last()?);
    let mut info = SHQUERYRBINFO {
        cbSize: size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    unsafe { SHQueryRecycleBinW(PCWSTR(root.as_ptr()), &mut info) }.ok()?;
    u64::try_from({ info.i64Size }).ok()
}

pub fn bin_state(path: &Path) -> Bin {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let policy = hkcu
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer")
        .and_then(|k| k.get_value::<u32, _>("NoRecycleFiles"))
        .unwrap_or(0)
        != 0;
    // Windows' default when the user never changed it.
    let total =
        winfs::free_and_total(path.ancestors().last().unwrap_or(path)).map_or(0, |(_, t)| t);
    const GB40: u64 = 40 * 1024 * 1024 * 1024;
    let default = total.min(GB40) / 10 + total.saturating_sub(GB40) / 20;
    let volume = winfs::volume_guid(path).and_then(|guid| {
        hkcu.open_subkey(format!(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}"
        ))
        .ok()
    });
    let used = bin_used(path);
    let Some(volume) = volume else {
        return Bin {
            disabled: policy,
            capacity: default,
            used,
        };
    };
    let nuke = volume.get_value::<u32, _>("NukeOnDelete").unwrap_or(0) != 0;
    let capacity = volume
        .get_value::<u32, _>("MaxCapacity")
        .map_or(default, |mb| u64::from(mb) * 1024 * 1024);
    Bin {
        disabled: policy || nuke,
        capacity,
        used,
    }
}

#[derive(Default)]
struct Seen {
    refused: bool,
    recycled: bool,
    error: Option<HRESULT>,
}

#[implement(IFileOperationProgressSink)]
struct Sink(Arc<Mutex<Seen>>);

impl IFileOperationProgressSink_Impl for Sink_Impl {
    fn PreDeleteItem(&self, flags: u32, _: Ref<IShellItem>) -> windows::core::Result<()> {
        // The shell clears this flag when it is about to delete for good: stop it.
        if flags & TSF_DELETE_RECYCLE_IF_POSSIBLE.0 as u32 == 0 {
            self.0.lock().unwrap().refused = true;
            return Err(E_ABORT.into());
        }
        Ok(())
    }
    fn PostDeleteItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        result: HRESULT,
        in_bin: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        let mut seen = self.0.lock().unwrap();
        if result.is_err() {
            seen.error = Some(result);
        } else if in_bin.is_some() {
            seen.recycled = true;
        }
        Ok(())
    }
    fn StartOperations(&self) -> windows::core::Result<()> {
        Ok(())
    }
    fn FinishOperations(&self, _: HRESULT) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreRenameItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostRenameItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreMoveItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostMoveItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreCopyItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostCopyItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreNewItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostNewItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: &PCWSTR,
        _: u32,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn UpdateProgress(&self, _: u32, _: u32) -> windows::core::Result<()> {
        Ok(())
    }
    fn ResetTimer(&self) -> windows::core::Result<()> {
        Ok(())
    }
    fn PauseTimer(&self) -> windows::core::Result<()> {
        Ok(())
    }
    fn ResumeTimer(&self) -> windows::core::Result<()> {
        Ok(())
    }
}

/// What `recycle` says when Windows reports that something is using the item.
pub const IN_USE: &str = "Something in it is in use, so it was left where it is.";

/// Sharing violation (two forms from the shell, two from Win32) or a mapped file.
fn means_in_use(code: HRESULT) -> bool {
    [0x8027_0027, 0x8027_0028, 0x8007_0020, 0x8007_04C8].contains(&(code.0 as u32))
}

/// `path` must already be verified. `size` is the larger of its length and size on disk.
pub fn recycle(path: &Path, size: u64, bin: &Bin) -> Result<(), String> {
    if !winfs::is_fixed_drive(path) {
        return Err(
            "This drive has no Recycle Bin (removable or network), so it was left in place.".into(),
        );
    }
    bin_accepts(bin, size)?;

    let seen = Arc::new(Mutex::new(Seen::default()));
    let name = winfs::wide(path);
    let result: windows::core::Result<()> = unsafe {
        // Already-initialised is fine.
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        (|| {
            let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)?;
            op.SetOperationFlags(FILEOPERATION_FLAGS(
                FOF_ALLOWUNDO.0
                    | FOF_NO_UI.0
                    | FOF_WANTNUKEWARNING.0
                    | FOFX_RECYCLEONDELETE.0
                    | FOFX_EARLYFAILURE.0,
            ))?;
            let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(name.as_ptr()), None)?;
            let sink: IFileOperationProgressSink = Sink(seen.clone()).into();
            op.DeleteItem(&item, &sink)?;
            op.PerformOperations()
        })()
    };
    let seen = seen.lock().unwrap();
    let gone = winfs::stat(path).is_err();
    if seen.recycled && gone {
        Ok(())
    } else if seen.refused {
        Err("Windows could not put this in the Recycle Bin, so it was left in place.".into())
    } else if gone {
        Err("It disappeared, but Windows did not confirm it reached the Recycle Bin.".into())
    } else {
        let code = seen.error.or(result.err().map(|e| e.code()));
        Err(match code {
            Some(c) if means_in_use(c) => IN_USE.into(),
            Some(c) => format!(
                "Windows could not recycle it (0x{:08X}). It may be in use.",
                c.0
            ),
            None => "Windows did not recycle it. It may be in use.".into(),
        })
    }
}
