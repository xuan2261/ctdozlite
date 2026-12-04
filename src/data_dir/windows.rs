use super::{has_explicit_data_dir, is_data_entry, prepare, write_private_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
use std::path::{Path, PathBuf};

#[derive(Default, Serialize, Deserialize)]
struct Settings {
    directory: Option<PathBuf>,
    remember_copy: Option<bool>,
}

fn settings_path() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").context("Cần LOCALAPPDATA để lưu cấu hình")?;
    let base = PathBuf::from(base);
    if !base.is_absolute() {
        bail!("LOCALAPPDATA phải là đường dẫn tuyệt đối");
    }
    Ok(base.join("ctdozlite").join("storage.json"))
}

fn load(path: &Path) -> Result<Settings> {
    match std::fs::read(path) {
        Ok(data) => {
            let settings: Settings =
                serde_json::from_slice(&data).context("Không đọc được cấu hình thư mục dữ liệu")?;
            if settings
                .directory
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            {
                bail!("Thư mục dữ liệu đã lưu phải là đường dẫn tuyệt đối");
            }
            Ok(settings)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(e).context("Không đọc được cấu hình thư mục dữ liệu"),
    }
}

fn lock(config: &Path) -> Result<File> {
    let path = config.with_extension("lock");
    fs::create_dir_all(path.parent().context("Thiếu thư mục cấu hình")?)?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.try_lock().context(
        "Không khóa được cấu hình thư mục dữ liệu. Hãy đóng lần khởi chạy khác và thử lại",
    )?;
    Ok(file)
}

fn save(path: &Path, settings: &Settings) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("Thiếu thư mục cấu hình")?)?;
    write_private_atomic(path, &serde_json::to_vec(settings)?)
}

pub(super) fn set_directory(args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--reset-data-dir") {
        if args.len() != 1 {
            bail!("Dùng riêng --reset-data-dir");
        }
        let config = settings_path()?;
        let _guard = lock(&config)?;
        let mut settings = load(&config)?;
        settings.directory = None;
        save(&config, &settings)?;
        return Ok(true);
    }
    let Some(index) = args.iter().position(|a| a == "--set-data-dir") else {
        return Ok(false);
    };
    if args.len() != 2 || index != 0 {
        bail!("Dùng riêng --set-data-dir <đường dẫn>");
    }
    let value = args
        .get(index + 1)
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .context("--set-data-dir yêu cầu đường dẫn")?;
    let path = PathBuf::from(value);
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if !path.is_absolute() {
        bail!("Thư mục dữ liệu phải là đường dẫn tuyệt đối hoặc tương đối với thư mục làm việc");
    }
    let config = settings_path()?;
    let _guard = lock(&config)?;
    let mut settings = load(&config)?;
    prepare(&path, true)?;
    settings.directory = Some(path.clone());
    save(&config, &settings)?;
    println!("{}", path.display());
    Ok(true)
}

pub(super) fn select(args: &[String], cwd: &Path, path: PathBuf, private: bool) -> Result<PathBuf> {
    let result = select_directory(args, cwd, path, private);
    if let Err(error) = &result {
        if matches!(prompt_mode(args), PromptMode::Gui) {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR};
            let message = wide(&format!("{error:#}"));
            let title = wide("Không mở được thư mục dữ liệu");
            // SAFETY: The UTF-16 buffers are NUL terminated and live through the modal call.
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    message.as_ptr(),
                    title.as_ptr(),
                    MB_ICONERROR,
                )
            };
        }
    }
    result
}

fn select_directory(args: &[String], cwd: &Path, path: PathBuf, private: bool) -> Result<PathBuf> {
    if has_explicit_data_dir(args) {
        prepare(&path, private)?;
        return Ok(path);
    }
    let suffix = path
        .strip_prefix(cwd)
        .context("Không xác định được hồ sơ dữ liệu")?;
    let config = match settings_path() {
        Ok(config) => config,
        Err(_) if prepare(&path, private).is_ok() => return Ok(path),
        Err(e) => return Err(e),
    };
    if let Some(base) = load(&config)?.directory {
        return prepare_saved(&base, suffix);
    }
    if prepare(&path, private).is_ok() {
        return Ok(path);
    }
    let _guard = lock(&config)?;
    let base = config
        .parent()
        .and_then(Path::parent)
        .context("Thiếu LOCALAPPDATA")?
        .join("Programs")
        .join("ctdozlite");
    fallback(&config, cwd, &base, suffix, |old, new| ask(old, new, args))
}

fn prepare_saved(base: &Path, suffix: &Path) -> Result<PathBuf> {
    prepare(base, false)?;
    let selected = base.join(suffix);
    if !suffix.as_os_str().is_empty() {
        prepare(&selected, true)?;
    }
    Ok(selected)
}

fn data_entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("Không đọc được {}", dir.display()))?
    {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(|name| {
            is_data_entry(name) || matches!(name, "zalo_history.db-journal" | "cache")
        }) {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn fallback(
    config: &Path,
    old: &Path,
    base: &Path,
    suffix: &Path,
    prompt: impl FnOnce(&Path, &Path) -> Result<(bool, bool)>,
) -> Result<PathBuf> {
    let mut settings = load(config)?;
    if let Some(saved) = &settings.directory {
        return prepare_saved(saved, suffix);
    }
    let selected = base.join(suffix);
    let entries = data_entries(old)?;
    let mut copy = false;
    if !entries.is_empty() {
        let (choice, remember) = match settings.remember_copy {
            Some(copy) => (copy, false),
            None => prompt(old, base)?,
        };
        copy = choice;
        if remember {
            settings.remember_copy = Some(copy);
        }
    }
    prepare(base, true)?;
    if !entries.is_empty() && !copy && !data_entries(base)?.is_empty() {
        bail!("Thư mục mới đã có dữ liệu. Dùng --set-data-dir để chọn thư mục");
    }
    settings.directory = Some(base.to_path_buf());
    let finish = || {
        prepare(&selected, true)?;
        save(config, &settings)
    };
    if copy {
        copy_entries(&entries, base, finish)
            .with_context(|| format!("Không sao chép được dữ liệu từ {}", old.display()))?;
    } else {
        finish()?;
    }
    Ok(selected)
}

fn copy_entries(
    entries: &[PathBuf],
    target: &Path,
    finish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut names = Vec::with_capacity(entries.len());
    for source in entries {
        let name = source.file_name().context("Thiếu tên tệp")?;
        let destination = target.join(name);
        match fs::symlink_metadata(&destination) {
            Ok(_) => bail!("Dữ liệu đích đã tồn tại: {}", destination.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        names.push(name);
    }
    let staging = target.join(format!(
        ".storage-copy-{}-{}",
        std::process::id(),
        super::NEXT_FILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::create_dir(&staging)?;
    let mut published = 0;
    let result = (|| {
        copy_children(entries, &staging)?;
        for name in &names {
            move_new(&staging.join(name), &target.join(name))?;
            published += 1;
        }
        finish()
    })();
    if let Err(error) = result {
        for name in names[..published].iter().rev() {
            move_new(&target.join(name), &staging.join(name)).with_context(|| {
                format!(
                    "{error:#}. Không hoàn tác được sao chép tại {}",
                    target.display()
                )
            })?;
        }
        // Staged files are disposable. Preserve the original migration error.
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    // The committed directory is already available if removing the empty staging folder fails.
    let _ = fs::remove_dir(&staging);
    Ok(())
}

fn copy_children(entries: &[PathBuf], target: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
    // A writer could change SQLite's database and WAL between their file copies.
    let _database_guards = entries
        .iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "db"))
        .map(|path| {
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
        })
        .collect::<io::Result<Vec<_>>>()?;
    for source in entries {
        let name = source
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Thiếu tên tệp"))?;
        copy_tree(source, &target.join(name))?;
    }
    Ok(())
}

fn copy_tree(source: &Path, target: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Không sao chép liên kết hoặc điểm nối",
        ));
    }
    if metadata.is_dir() {
        fs::create_dir(target)?;
        let children = fs::read_dir(source)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        copy_children(&children, target)?;
    } else {
        // Inherit the destination ACL and leave files writable by the current user.
        io::copy(&mut File::open(source)?, &mut File::create_new(target)?)?;
    }
    Ok(())
}

fn move_new(source: &Path, target: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let source: Vec<_> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target: Vec<_> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: Both paths are NUL terminated and live through the call. Zero flags forbid replacement.
    if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

enum PromptMode {
    Gui,
    Terminal,
    Unavailable,
}

fn prompt_mode(args: &[String]) -> PromptMode {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    if [
        "--mcp",
        "--agent",
        "--tg-bridge",
        "--api-only",
        "--auth",
        "--print-data-dir",
    ]
    .into_iter()
    .any(has)
        || (has("--logout") && !has("--gui") && !has("--tui") && !has("--qr"))
    {
        return PromptMode::Unavailable;
    }
    if !has("--gui")
        && (has("--tui") || has("--qr") || args.iter().any(|a| a.starts_with("--phone")))
    {
        return PromptMode::Terminal;
    }
    PromptMode::Gui
}

fn ask(old: &Path, new: &Path, args: &[String]) -> Result<(bool, bool)> {
    use std::io::{IsTerminal, Write};
    let mode = prompt_mode(args);
    if matches!(mode, PromptMode::Unavailable) {
        bail!("Cần chọn cách xử lý dữ liệu cũ. Mở giao diện hoặc dùng --set-data-dir");
    }
    if matches!(mode, PromptMode::Terminal) {
        if !std::io::stdin().is_terminal() {
            bail!("Cần giao diện để chọn sao chép dữ liệu; dùng --set-data-dir để chọn thư mục");
        }
        eprintln!(
            "Không ghi được {}. Chuyển sang {}. Sao chép dữ liệu [y] hay bắt đầu mới [n]? Có thể đổi thư mục bằng --set-data-dir.",
            old.display(),
            new.display()
        );
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        let copy = match answer.trim().to_ascii_lowercase().as_str() {
            "y" => true,
            "n" => false,
            _ => bail!("Lựa chọn không hợp lệ"),
        };
        eprint!("Không hỏi lại? [y/n] ");
        std::io::stderr().flush()?;
        answer.clear();
        std::io::stdin().read_line(&mut answer)?;
        return match answer.trim().to_ascii_lowercase().as_str() {
            "y" => Ok((copy, true)),
            "n" => Ok((copy, false)),
            _ => bail!("Lựa chọn không hợp lệ"),
        };
    }
    dialog(old, new)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn dialog(old: &Path, new: &Path) -> Result<(bool, bool)> {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION,
    };
    let title = wide("Thư mục dữ liệu");
    let heading = wide("Không thể ghi vào thư mục dữ liệu cũ");
    let text = wide(&format!(
        "Thư mục cũ: {}\nThư mục dự phòng: {}\n\nĐóng các phiên ctdozlite khác trước khi sao chép. \
         Bạn muốn sao chép dữ liệu hay bắt đầu mới? \
         Bạn có thể đổi thư mục sau bằng --set-data-dir <đường dẫn>.",
        old.display(),
        new.display()
    ));
    let copy = wide("Sao chép dữ liệu");
    let fresh = wide("Bắt đầu mới");
    let remember = wide("Không hỏi lại");
    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: 100,
            pszButtonText: copy.as_ptr(),
        },
        TASKDIALOG_BUTTON {
            nButtonID: 101,
            pszButtonText: fresh.as_ptr(),
        },
    ];
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        pszWindowTitle: title.as_ptr(),
        pszMainInstruction: heading.as_ptr(),
        pszContent: text.as_ptr(),
        cButtons: 2,
        pButtons: buttons.as_ptr(),
        pszVerificationText: remember.as_ptr(),
        ..Default::default()
    };
    let mut button = 0;
    let mut checked = 0;
    type TaskDialog =
        unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut i32) -> i32;
    let library_name = wide("comctl32.dll");
    // SAFETY: The manifest selects Common Controls v6. Loading on demand also allows
    // library consumers without that manifest to start and report an unavailable dialog.
    let result = unsafe {
        let library = LoadLibraryExW(
            library_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if library.is_null() {
            bail!("Không tải được thư viện hộp thoại; dùng --set-data-dir");
        }
        let proc = GetProcAddress(library, c"TaskDialogIndirect".as_ptr().cast());
        let result = proc.map(|proc| {
            // The symbol uses the TaskDialogIndirect Windows ABI, and all buffers outlive the call.
            let show: TaskDialog = std::mem::transmute(proc);
            show(&config, &mut button, std::ptr::null_mut(), &mut checked)
        });
        FreeLibrary(library);
        result
    }
    .context("Không có hộp thoại dữ liệu; dùng --set-data-dir")?;
    if result < 0 {
        bail!("Không mở được hộp thoại dữ liệu ({result:#x}); dùng --set-data-dir");
    }
    match button {
        100 => Ok((true, checked != 0)),
        101 => Ok((false, checked != 0)),
        _ => bail!("Đã hủy chọn thư mục dữ liệu"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ctdozlite-storage-{}-{}",
                std::process::id(),
                super::super::NEXT_FILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn config(&self) -> PathBuf {
            self.0.join("settings").join("storage.json")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove storage fixture");
        }
    }

    #[test]
    fn copy_preserves_originals_profiles_and_installer_files() {
        let fixture = Fixture::new();
        let old = fixture.0.join("old");
        let new = fixture.0.join("new");
        let profile = Path::new("profiles").join("example");
        fs::create_dir_all(old.join(&profile)).unwrap();
        fs::create_dir(&new).unwrap();
        fs::write(new.join("ctdozlite.exe"), b"installed file").unwrap();
        fs::write(old.join("zalo_history.db-wal"), b"fixture").unwrap();
        fs::write(old.join(&profile).join("session.json"), b"fixture").unwrap();
        let config = fixture.config();
        let selected = fallback(&config, &old, &new, &profile, |from, to| {
            assert_eq!(from, old);
            assert_eq!(to, new);
            Ok((true, true))
        })
        .unwrap();
        assert_eq!(selected, new.join(profile));
        assert_eq!(fs::read(selected.join("session.json")).unwrap(), b"fixture");
        assert_eq!(
            fs::read(new.join("zalo_history.db-wal")).unwrap(),
            b"fixture"
        );
        assert!(old.join("zalo_history.db-wal").is_file());
        assert_eq!(
            fs::read(new.join("ctdozlite.exe")).unwrap(),
            b"installed file"
        );
        assert_eq!(load(&config).unwrap().remember_copy, Some(true));
        assert_eq!(
            fallback(&config, &old, &new, Path::new(""), |_, _| panic!(
                "already saved"
            ))
            .unwrap(),
            new
        );
    }

    #[test]
    fn empty_old_directory_saves_fallback_without_prompting() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let new = fixture.0.join("new");
        let selected = fallback(&config, &fixture.0, &new, Path::new(""), |_, _| {
            panic!("no old data")
        })
        .unwrap();
        assert_eq!(selected, new);
        assert_eq!(load(&config).unwrap().directory, Some(new));
    }

    #[test]
    fn remembered_fresh_choice_skips_the_prompt() {
        let fixture = Fixture::new();
        let old = fixture.0.join("old");
        fs::create_dir(&old).unwrap();
        fs::write(old.join("session.json"), b"fixture").unwrap();
        let config = fixture.config();
        fallback(
            &config,
            &old,
            &fixture.0.join("first"),
            Path::new(""),
            |_, _| Ok((false, true)),
        )
        .unwrap();
        let mut settings = load(&config).unwrap();
        settings.directory = None;
        save(&config, &settings).unwrap();
        let second = fixture.0.join("second");
        fallback(&config, &old, &second, Path::new(""), |_, _| {
            panic!("remembered")
        })
        .unwrap();
        assert!(old.join("session.json").is_file());
        assert!(!second.join("session.json").exists());
    }

    #[test]
    fn unavailable_prompt_and_copy_conflict_leave_config_unsaved() {
        let fixture = Fixture::new();
        let old = fixture.0.join("old");
        let new = fixture.0.join("new");
        fs::create_dir(&old).unwrap();
        fs::create_dir(&new).unwrap();
        fs::write(old.join("session.json"), b"old").unwrap();
        fs::write(new.join("session.json"), b"new").unwrap();
        let config = fixture.config();
        for result in [
            fallback(&config, &old, &new, Path::new(""), |_, _| {
                ask(&old, &new, &["--print-data-dir".into()])
            }),
            fallback(&config, &old, &new, Path::new(""), |_, _| Ok((true, true))),
        ] {
            assert!(result.is_err());
            assert!(!config.exists());
        }
        assert_eq!(fs::read(new.join("session.json")).unwrap(), b"new");
    }

    #[test]
    fn failed_copy_and_failed_commit_leave_no_published_files() {
        let fixture = Fixture::new();
        let source = fixture.0.join("session.json");
        let target = fixture.0.join("new");
        fs::write(&source, b"fixture").unwrap();
        fs::create_dir(&target).unwrap();
        assert!(copy_entries(
            &[source.clone(), fixture.0.join("missing")],
            &target,
            || { panic!("copy must fail before commit") }
        )
        .is_err());
        assert!(copy_entries(&[source], &target, || bail!("fixture commit failure")).is_err());
        assert_eq!(fs::read_dir(target).unwrap().count(), 0);
    }
}
